//! SARIF 2.1.0 output of "irulescan check --format sarif", for GitHub code scanning and
//! other SARIF viewers. The document is deterministic: no timestamps, no absolute paths.

use std::collections::HashMap;

use serde_json::{json, Map, Value};

use crate::rules::{Rule, RULES};
use crate::{format_context, Finding, Selection, Severity};

const INFORMATION_URI: &str = "https://github.com/simonkowallik/irulescan";
const SRCROOT: &str = "%SRCROOT%";
/// GitHub code scanning rejects runs with more results.
pub const MAX_RESULTS_PER_RUN: usize = 25_000;

/// The findings of one scanned file; suppressed ones are listed as such.
pub struct ScannedFile<'a> {
    /// The name the scan used: a path as given on the command line, or "STDIN".
    pub path: &'a str,
    pub selection: Selection<'a>,
}

impl<'a> ScannedFile<'a> {
    /// A scanned file for the SARIF log. Findings that comments suppress are kept only with
    /// `show_suppressed`: GitHub code scanning ignores the "suppressions" marker and shows such
    /// results as open alerts.
    pub fn new(path: &'a str, mut selection: Selection<'a>, show_suppressed: bool) -> Self {
        if !show_suppressed {
            selection.suppressed.clear();
        }
        ScannedFile { path, selection }
    }
}

impl ScannedFile<'_> {
    fn findings(&self) -> impl Iterator<Item = &Finding<'_>> {
        self.selection.reported.iter().chain(self.selection.suppressed.iter())
    }
}

/// Where an artifact is: a repository-relative uri (with "%SRCROOT%") or an absolute one.
struct Uri {
    text: String,
    relative: bool,
}

/// Validates the repository path of the scan directory: relative, without "..", no trailing
/// slash. An empty prefix means none.
pub fn normalize_prefix(prefix: &str) -> Result<Option<String>, String> {
    if prefix.starts_with('/') || prefix.starts_with('\\') {
        return Err(format!("--sarif-path-prefix must be relative to the repository root: {prefix}"));
    }
    let segments: Vec<&str> = prefix.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
    if segments.contains(&"..") {
        return Err(format!("--sarif-path-prefix must not contain \"..\": {prefix}"));
    }
    Ok((!segments.is_empty()).then(|| segments.join("/")))
}

/// Percent-encodes everything but the unreserved characters and "/" (RFC 3986), byte by byte
/// so that non-ASCII characters become their UTF-8 bytes.
fn percent_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'/') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn artifact_uri(path: &str, prefix: Option<&str>) -> Uri {
    if path.starts_with('/') {
        return Uri { text: format!("file://{}", percent_encode(path)), relative: false };
    }
    let joined = match prefix {
        Some(prefix) => format!("{prefix}/{path}"),
        None => path.to_string(),
    };
    Uri { text: percent_encode(&joined), relative: true }
}

fn is_outside_repository(path: &str) -> bool {
    path.starts_with('/') || path.split('/').any(|segment| segment == "..")
}

/// Problems the user should know about; the document is written anyway.
pub fn warnings(files: &[ScannedFile]) -> Vec<String> {
    let mut warnings = Vec::new();
    for file in files.iter().filter(|f| f.findings().next().is_some()) {
        if is_outside_repository(file.path) {
            warnings.push(format!(
                "WARNING: {} is outside the repository root, GitHub code scanning cannot show it",
                file.path
            ));
        }
    }
    let count = result_count(files);
    if count > MAX_RESULTS_PER_RUN {
        warnings.push(format!(
            "WARNING: {count} results, GitHub code scanning accepts at most {MAX_RESULTS_PER_RUN} per run"
        ));
    }
    warnings
}

/// The number of results: findings that share file, rule, line, command and object, and that are
/// reported or suppressed alike, are one result.
pub fn result_count(files: &[ScannedFile]) -> usize {
    files.iter().map(|f| groups(f).len()).sum()
}

/// The findings of one file that become one SARIF result. GitHub code scanning shows every result
/// as an alert: "expr 1 + 1" has one finding per token, three alerts on one line.
struct Group<'f, 'a> {
    /// In order of appearance, never empty.
    findings: Vec<&'f Finding<'a>>,
    /// The findings are in the suppressed list of the selection.
    suppressed: bool,
}

type GroupKey<'a> = (bool, Option<&'a str>, &'static str, usize, &'a str);

/// Groups by suppressed or not, object, rule, line and command. The order of the groups is the
/// order of their first finding, reported findings before suppressed ones.
fn groups<'f, 'a>(file: &'f ScannedFile<'a>) -> Vec<Group<'f, 'a>> {
    let mut groups: Vec<Group<'f, 'a>> = Vec::new();
    let mut index: HashMap<GroupKey<'a>, usize> = HashMap::new();
    let lists = [(&file.selection.reported, false), (&file.selection.suppressed, true)];
    for (findings, suppressed) in lists {
        for finding in findings {
            let key = (suppressed, finding.object, finding.message.rule.name, finding.line, finding.context);
            match index.get(&key) {
                Some(&position) => groups[position].findings.push(finding),
                None => {
                    index.insert(key, groups.len());
                    groups.push(Group { findings: vec![finding], suppressed });
                }
            }
        }
    }
    groups
}

impl Group<'_, '_> {
    fn first(&self) -> &Finding<'_> {
        self.findings[0]
    }

    fn severity(&self) -> Severity {
        if self.findings.iter().any(|f| f.severity == Severity::Dangerous) { Severity::Dangerous } else { Severity::Warning }
    }
}

fn level(severity: Severity) -> &'static str {
    match severity {
        Severity::Dangerous => "error",
        Severity::Warning => "warning",
    }
}

/// The two rules whose findings can be either type default to the worse one.
fn rule_level(rule: &Rule) -> &'static str {
    if rule.dangerous { "error" } else { "warning" }
}

fn rule_descriptor(rule: &Rule) -> Value {
    let mut properties = Map::new();
    properties.insert("tags".into(), json!(rule.tags));
    properties.insert("precision".into(), json!(rule.precision));
    if let Some(score) = rule.security_severity {
        properties.insert("security-severity".into(), json!(score));
    }
    json!({
        "id": rule.name,
        "name": rule.name,
        "shortDescription": { "text": rule.summary },
        "fullDescription": { "text": rule.summary },
        "help": { "text": rule.help, "markdown": rule.help },
        "defaultConfiguration": { "level": rule_level(rule) },
        "properties": properties,
    })
}

/// The position of the rule in the rules array of the document.
fn rule_index(rule: &Rule) -> Option<usize> {
    RULES.iter().position(|candidate| candidate.name == rule.name)
}

/// The message of the most severe findings of the group, with every location once, in order of
/// appearance: "unsafe expression, use braces `{ .. }` at `1`, `+` in `expr 1 + 1`". Less severe
/// findings of the group are not listed. Findings of the same severity with another message
/// follow after a semicolon.
fn message_text(group: &Group) -> String {
    let severity = group.severity();
    let mut messages: Vec<(&str, Vec<String>)> = Vec::new();
    for finding in group.findings.iter().filter(|f| f.severity == severity) {
        let position = match messages.iter().position(|(text, _)| *text == finding.message.text) {
            Some(position) => position,
            None => {
                messages.push((finding.message.text, Vec::new()));
                messages.len() - 1
            }
        };
        // a location can be a whole block: one line, cut like the context
        let location = format_context(finding.location);
        if !finding.location.is_empty() && !messages[position].1.contains(&location) {
            messages[position].1.push(location);
        }
    }
    let mut text = String::new();
    if let Some(object) = group.first().object {
        text.push_str(&format!("[iRule {object}] "));
    }
    let parts: Vec<String> = messages
        .iter()
        .map(|(message, locations)| {
            if locations.is_empty() {
                (*message).to_string()
            } else {
                let list: Vec<String> = locations.iter().map(|location| format!("`{location}`")).collect();
                format!("{message} at {}", list.join(", "))
            }
        })
        .collect();
    text.push_str(&parts.join("; "));
    text.push_str(&format!(" in `{}`", format_context(group.first().context)));
    text
}

/// The suppressions of the findings of the group, one entry per distinct reason.
fn suppressions(group: &Group) -> Option<Value> {
    let mut entries: Vec<Value> = Vec::new();
    for suppressed in group.findings.iter().filter_map(|f| f.suppressed_by.as_ref()) {
        let mut entry = Map::new();
        entry.insert("kind".into(), json!("inSource"));
        let reason = suppressed.reason.trim();
        if !reason.is_empty() {
            entry.insert("justification".into(), json!(reason));
        }
        let entry = Value::Object(entry);
        if !entries.contains(&entry) {
            entries.push(entry);
        }
    }
    (!entries.is_empty()).then_some(Value::Array(entries))
}

/// With --no-suppressions a finding keeps its comment but is reported, and must not be marked:
/// only a group from the suppressed list gets "suppressions".
fn result_object(group: &Group, uri: &Uri, artifact_index: usize) -> Value {
    let finding = group.first();
    let mut artifact = Map::new();
    artifact.insert("uri".into(), json!(uri.text));
    if uri.relative {
        artifact.insert("uriBaseId".into(), json!(SRCROOT));
        artifact.insert("index".into(), json!(artifact_index));
    }
    let mut location = json!({
        "physicalLocation": {
            "artifactLocation": artifact,
            // SARIF lines start at 1
            "region": { "startLine": finding.line.max(1) },
        }
    });
    if let Some(object) = finding.object {
        location["logicalLocations"] = json!([{ "name": object, "kind": "member" }]);
    }
    let mut result = json!({
        "ruleId": finding.message.rule.name,
        "level": level(group.severity()),
        "message": { "text": message_text(group) },
        "locations": [location],
    });
    if let Some(index) = rule_index(finding.message.rule) {
        result["ruleIndex"] = json!(index);
    }
    if group.suppressed && let Some(suppressions) = suppressions(group) {
        result["suppressions"] = suppressions;
    }
    result
}

fn artifact_entry(uri: &Uri) -> Value {
    if uri.relative {
        json!({ "location": { "uri": uri.text, "uriBaseId": SRCROOT } })
    } else {
        json!({ "location": { "uri": uri.text } })
    }
}

/// The SARIF log for the scanned files. `path_prefix` comes from `normalize_prefix`.
pub fn to_sarif(files: &[ScannedFile], path_prefix: Option<&str>) -> Value {
    let mut artifacts = Vec::new();
    let mut results = Vec::new();
    for file in files {
        let uri = artifact_uri(file.path, path_prefix);
        let index = artifacts.len();
        artifacts.push(artifact_entry(&uri));
        results.extend(groups(file).iter().map(|group| result_object(group, &uri, index)));
    }
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": "irulescan",
                "version": env!("CARGO_PKG_VERSION"),
                "informationUri": INFORMATION_URI,
                "rules": RULES.iter().map(|rule| rule_descriptor(rule)).collect::<Vec<_>>(),
            }},
            "originalUriBaseIds": { SRCROOT: { "description": { "text":
                "the repository root, or the directory irulescan ran in when --sarif-path-prefix is not given" } } },
            "artifacts": artifacts,
            "results": results,
        }]
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{messages, scan, Suppression};

    fn finding<'a>(severity: Severity, message: crate::messages::Message, line: usize) -> Finding<'a> {
        Finding { severity, message, location: "$x", context: "expr $x + 1", line, suppressed_by: None, object: None }
    }

    fn file<'a>(path: &'a str, reported: Vec<Finding<'a>>, suppressed: Vec<Finding<'a>>) -> ScannedFile<'a> {
        ScannedFile { path, selection: Selection { reported, suppressed } }
    }

    fn doc(files: &[ScannedFile], prefix: Option<&str>) -> Value {
        to_sarif(files, prefix)
    }

    fn uri(path: &str, prefix: Option<&str>) -> (String, bool) {
        let uri = artifact_uri(path, prefix);
        (uri.text, uri.relative)
    }

    #[test]
    fn empty_input_is_a_valid_log() {
        let log = doc(&[], None);
        assert_eq!(log["version"], "2.1.0");
        let run = &log["runs"][0];
        assert_eq!(run["results"], json!([]));
        assert_eq!(run["artifacts"], json!([]));
        assert_eq!(run["tool"]["driver"]["name"], "irulescan");
        assert_eq!(run["tool"]["driver"]["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(run["tool"]["driver"]["rules"].as_array().map(Vec::len), Some(RULES.len()));
    }

    #[test]
    fn every_rule_is_listed_once_with_its_metadata() {
        let log = doc(&[], None);
        let rules = log["runs"][0]["tool"]["driver"]["rules"].as_array().cloned().unwrap_or_default();
        for (rule, entry) in RULES.iter().zip(&rules) {
            assert_eq!(entry["id"], rule.name);
            assert_eq!(entry["properties"]["tags"], json!(rule.tags));
            assert_eq!(entry["properties"]["precision"], rule.precision);
            assert_eq!(entry["properties"].get("security-severity").and_then(Value::as_str), rule.security_severity);
            assert!(!entry["help"]["text"].as_str().unwrap_or("").is_empty());
        }
        let mut ids: Vec<&str> = rules.iter().filter_map(|r| r["id"].as_str()).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), RULES.len());
    }

    #[test]
    fn levels_and_rule_index() {
        let files = [file(
            "irules/a.irule",
            vec![
                finding(Severity::Dangerous, messages::DANGEROUS_UNSAFE_EXPRESSION, 3),
                finding(Severity::Warning, messages::DEPRECATED_COMMAND, 7),
            ],
            vec![],
        )];
        let log = doc(&files, None);
        let results = &log["runs"][0]["results"];
        assert_eq!(results[0]["level"], "error");
        assert_eq!(results[1]["level"], "warning");
        let rules = &log["runs"][0]["tool"]["driver"]["rules"];
        for result in results.as_array().into_iter().flatten() {
            let index = result["ruleIndex"].as_u64().unwrap_or(u64::MAX) as usize;
            assert_eq!(rules[index]["id"], result["ruleId"]);
        }
        assert_eq!(results[0]["ruleId"], "unsafe-expression");
        assert_eq!(results[1]["ruleId"], "deprecated-command");
        assert_eq!(results[0]["locations"][0]["physicalLocation"]["region"]["startLine"], 3);
        assert_eq!(
            results[0]["message"]["text"],
            format!("{} at `$x` in `expr $x + 1`", messages::DANGEROUS_UNSAFE_EXPRESSION.text)
        );
    }

    /// "expr 1 + 1": one finding per token.
    fn token<'a>(severity: Severity, location: &'a str, line: usize) -> Finding<'a> {
        Finding {
            severity,
            message: if severity == Severity::Dangerous { messages::DANGEROUS_UNSAFE_EXPRESSION } else { messages::UNSAFE_EXPRESSION },
            location,
            context: "expr 1 + 1",
            line,
            suppressed_by: None,
            object: None,
        }
    }

    fn results_of(files: &[ScannedFile]) -> Vec<Value> {
        doc(files, None)["runs"][0]["results"].as_array().cloned().unwrap_or_default()
    }

    #[test]
    fn findings_of_one_command_and_rule_are_one_result() {
        let reported = vec![
            token(Severity::Warning, "1", 2),
            token(Severity::Warning, "+", 2),
            token(Severity::Warning, "1", 2),
            // another line, the same text: another result
            token(Severity::Warning, "1", 5),
        ];
        let files = [file("a.irule", reported, vec![])];
        let results = results_of(&files);
        assert_eq!(results.len(), 2);
        assert_eq!(result_count(&files), 2);
        assert_eq!(
            results[0]["message"]["text"],
            format!("{} at `1`, `+` in `expr 1 + 1`", messages::UNSAFE_EXPRESSION.text)
        );
        assert_eq!(results[0]["locations"][0]["physicalLocation"]["region"]["startLine"], 2);
        assert_eq!(results[1]["locations"][0]["physicalLocation"]["region"]["startLine"], 5);
    }

    #[test]
    fn the_most_severe_findings_name_the_result() {
        let reported = vec![
            token(Severity::Warning, "1", 2),
            token(Severity::Warning, "+", 2),
            token(Severity::Dangerous, "$one", 2),
            token(Severity::Dangerous, "$two", 2),
            token(Severity::Dangerous, "$one", 2),
        ];
        let results = results_of(&[file("a.irule", reported, vec![])]);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0]["level"], "error");
        assert_eq!(
            results[0]["message"]["text"],
            format!("{} at `$one`, `$two` in `expr 1 + 1`", messages::DANGEROUS_UNSAFE_EXPRESSION.text)
        );
    }

    #[test]
    fn rule_context_and_object_separate_results() {
        let mut other_rule = token(Severity::Warning, "1", 2);
        other_rule.message = messages::DEPRECATED_COMMAND;
        let mut other_context = token(Severity::Warning, "1", 2);
        other_context.context = "expr 1 + 2";
        let mut in_object = token(Severity::Warning, "1", 2);
        in_object.object = Some("/Common/a");
        let mut in_other_object = token(Severity::Warning, "1", 2);
        in_other_object.object = Some("/Common/b");
        let mut in_object_again = token(Severity::Warning, "+", 2);
        in_object_again.object = Some("/Common/a");
        let reported = vec![token(Severity::Warning, "1", 2), other_rule, other_context, in_object, in_other_object, in_object_again];
        let results = results_of(&[file("a.irule", reported, vec![])]);
        assert_eq!(results.len(), 5);
        let object_text = results[3]["message"]["text"].as_str().unwrap_or("");
        assert!(object_text.starts_with("[iRule /Common/a] "), "{object_text}");
        assert!(object_text.ends_with("at `1`, `+` in `expr 1 + 1`"), "{object_text}");
    }

    #[test]
    fn suppressed_findings_are_grouped_apart_and_keep_their_marker() {
        let comment = Suppression { comment: "# irulescan: ignore", line: 1, reason: "checked" };
        let mut one = token(Severity::Warning, "1", 2);
        one.suppressed_by = Some(comment.clone());
        let mut plus = token(Severity::Warning, "+", 2);
        plus.suppressed_by = Some(comment);
        let files = [file("a.irule", vec![token(Severity::Warning, "1", 2)], vec![one, plus])];
        let results = results_of(&files);
        assert_eq!(results.len(), 2);
        assert!(results[0].get("suppressions").is_none());
        assert_eq!(results[1]["suppressions"], json!([{ "kind": "inSource", "justification": "checked" }]));
        assert!(results[1]["message"]["text"].as_str().unwrap_or("").contains("at `1`, `+` in"));
        assert_eq!(result_count(&files), 2);
    }

    #[test]
    fn security_severity_only_on_security_rules() {
        let log = doc(&[], None);
        for entry in log["runs"][0]["tool"]["driver"]["rules"].as_array().into_iter().flatten() {
            let has = entry["properties"].get("security-severity").is_some();
            let tags = entry["properties"]["tags"].as_array().cloned().unwrap_or_default();
            assert_eq!(has, tags.contains(&json!("security")), "{}", entry["id"]);
        }
    }

    #[test]
    fn default_levels_cover_every_finding_of_a_rule() {
        // an always-dangerous rule must not default to warning, and the other way round
        let script = "when HTTP_REQUEST { uplevel $x; foo_bar_unknown; client_addr }\nset a [";
        for finding in scan(script) {
            let default = rule_level(finding.message.rule);
            let dual = matches!(finding.message.rule.name, "unsafe-expression" | "unsafe-code-block");
            assert!(dual || default == level(finding.severity), "{}", finding.message.rule.name);
        }
    }

    #[test]
    fn line_zero_becomes_one() {
        let files = [file("a.irule", vec![finding(Severity::Warning, messages::DEPRECATED_COMMAND, 0)], vec![])];
        assert_eq!(doc(&files, None)["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"], 1);
    }

    #[test]
    fn named_irule_gets_logical_location_and_prefix() {
        let mut f = finding(Severity::Warning, messages::DEPRECATED_COMMAND, 5);
        f.object = Some("/Common/my_rule");
        let log = doc(&[file("bigip.conf", vec![f], vec![])], None);
        let result = &log["runs"][0]["results"][0];
        assert_eq!(result["locations"][0]["logicalLocations"], json!([{ "name": "/Common/my_rule", "kind": "member" }]));
        assert!(result["message"]["text"].as_str().unwrap_or("").starts_with("[iRule /Common/my_rule] "));
    }

    #[test]
    fn suppressed_findings_are_marked() {
        let mut with_reason = finding(Severity::Dangerous, messages::DANGEROUS_UNSAFE_EXPRESSION, 2);
        with_reason.suppressed_by = Some(Suppression { comment: "# irulescan: ignore", line: 1, reason: "checked by hand" });
        let mut without = finding(Severity::Warning, messages::DEPRECATED_COMMAND, 4);
        without.suppressed_by = Some(Suppression { comment: "# irulescan: ignore", line: 1, reason: "" });
        let log = doc(&[file("a.irule", vec![], vec![with_reason, without])], None);
        let results = &log["runs"][0]["results"];
        assert_eq!(results[0]["suppressions"], json!([{ "kind": "inSource", "justification": "checked by hand" }]));
        assert_eq!(results[1]["suppressions"], json!([{ "kind": "inSource" }]));
        let reported = doc(&[file("a.irule", vec![finding(Severity::Warning, messages::DEPRECATED_COMMAND, 1)], vec![])], None);
        assert!(reported["runs"][0]["results"][0].get("suppressions").is_none());
    }

    #[test]
    fn suppressed_findings_are_left_out_unless_shown() {
        let selection = || Selection {
            reported: vec![finding(Severity::Warning, messages::DEPRECATED_COMMAND, 1)],
            suppressed: vec![finding(Severity::Dangerous, messages::DANGEROUS_UNSAFE_EXPRESSION, 2)],
        };
        let left_out = ScannedFile::new("a.irule", selection(), false);
        assert_eq!(result_count(std::slice::from_ref(&left_out)), 1);
        assert_eq!(doc(&[left_out], None)["runs"][0]["results"].as_array().map(Vec::len), Some(1));
        let shown = ScannedFile::new("a.irule", selection(), true);
        assert_eq!(result_count(std::slice::from_ref(&shown)), 2);
        assert_eq!(doc(&[shown], None)["runs"][0]["results"].as_array().map(Vec::len), Some(2));
    }

    #[test]
    fn artifacts_are_shared_by_index() {
        let files = [
            file("a.irule", vec![finding(Severity::Warning, messages::DEPRECATED_COMMAND, 1)], vec![]),
            file("b.irule", vec![finding(Severity::Warning, messages::DEPRECATED_COMMAND, 1)], vec![]),
        ];
        let run = &doc(&files, Some("x"))["runs"][0];
        assert_eq!(run["artifacts"][1]["location"], json!({ "uri": "x/b.irule", "uriBaseId": "%SRCROOT%" }));
        let location = &run["results"][1]["locations"][0]["physicalLocation"]["artifactLocation"];
        assert_eq!(location, &json!({ "uri": "x/b.irule", "uriBaseId": "%SRCROOT%", "index": 1 }));
    }

    #[test]
    fn stdin_is_a_relative_artifact_named_stdin() {
        let files = [file("STDIN", vec![finding(Severity::Warning, messages::DEPRECATED_COMMAND, 1)], vec![])];
        let run = &doc(&files, None)["runs"][0];
        assert_eq!(run["artifacts"][0]["location"]["uri"], "STDIN");
        assert_eq!(run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "STDIN");
    }

    #[test]
    fn paths_are_percent_encoded() {
        assert_eq!(uri("a b.irule", None), ("a%20b.irule".to_string(), true));
        assert_eq!(uri("x#y?z%.irule", None).0, "x%23y%3Fz%25.irule");
        assert_eq!(uri("ä.irule", None).0, "%C3%A4.irule");
        assert_eq!(uri("dir/a\\b.irule", None).0, "dir/a%5Cb.irule");
        assert_eq!(uri("a~b-c_d.e/f", None).0, "a~b-c_d.e/f");
    }

    #[test]
    fn dot_dot_is_kept_and_absolute_paths_are_file_uris() {
        assert_eq!(uri("../x.irule", None), ("../x.irule".to_string(), true));
        assert_eq!(uri("/etc/my x.irule", Some("irules")), ("file:///etc/my%20x.irule".to_string(), false));
        let files = [file("/etc/x.irule", vec![finding(Severity::Warning, messages::DEPRECATED_COMMAND, 1)], vec![])];
        let artifact = &doc(&files, None)["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"];
        assert_eq!(artifact, &json!({ "uri": "file:///etc/x.irule" }));
        assert_eq!(warnings(&files).len(), 1);
        let up = [file("../x.irule", vec![finding(Severity::Warning, messages::DEPRECATED_COMMAND, 1)], vec![])];
        assert_eq!(warnings(&up).len(), 1);
    }

    #[test]
    fn prefix_is_prepended_and_encoded() {
        assert_eq!(uri("a/b.irule", Some("my irules/sub")).0, "my%20irules/sub/a/b.irule");
    }

    #[test]
    fn prefix_validation() {
        assert_eq!(normalize_prefix(""), Ok(None));
        assert_eq!(normalize_prefix("./irules/"), Ok(Some("irules".to_string())));
        assert_eq!(normalize_prefix("a//b/./c"), Ok(Some("a/b/c".to_string())));
        assert!(normalize_prefix("/abs").is_err());
        assert!(normalize_prefix("a/../b").is_err());
        assert!(normalize_prefix("..").is_err());
    }

    #[test]
    fn too_many_results_are_warned_about() {
        // one result per line here: findings of one line would be grouped
        let many: Vec<_> = (1..=MAX_RESULTS_PER_RUN + 1).map(|line| finding(Severity::Warning, messages::DEPRECATED_COMMAND, line)).collect();
        let warned = warnings(&[file("a.irule", many, vec![])]);
        assert!(warned.iter().any(|w| w.contains("25000")));
    }

    #[test]
    fn long_non_ascii_context_does_not_panic() {
        let context = "ä".repeat(150);
        let mut f = finding(Severity::Warning, messages::DEPRECATED_COMMAND, 1);
        f.context = &context;
        let text = message_text(&Group { findings: vec![&f], suppressed: false });
        assert!(text.ends_with("<truncated>`"));
    }
}
