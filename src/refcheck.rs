//! Compares a reference document with fresh scan results.
//!
//! Two documents are equal when they are equal with arrays treated as multisets (order is irrelevant,
//! duplicates count) at every level and objects compared by key. The report lines say where they differ.

use std::collections::{HashMap, VecDeque};

use serde_json::Value;

const EXTRA_IN_REFERENCE: &str = "Extra in reference: ";
const EXTRA_IN_SCAN: &str = "Extra in scan_results: ";
const MISMATCH: &str = "Mismatch (reference != scan): ";

/// Report lines for the differences between reference and scan results, empty when they are equal.
///
/// Per array and object the lines follow the reference order first, then the entries only the scan has.
pub fn compare(reference: &Value, scan: &Value) -> Vec<String> {
    let mut lines = Vec::new();
    diff(reference, scan, &mut String::new(), &mut lines);
    lines
}

fn diff(reference: &Value, scan: &Value, path: &mut String, lines: &mut Vec<String>) {
    match (reference, scan) {
        (Value::Object(reference), Value::Object(scan)) => {
            for (key, reference_value) in reference {
                let length = path.len();
                path.push('.');
                path.push_str(key);
                match scan.get(key) {
                    Some(scan_value) => diff(reference_value, scan_value, path, lines),
                    None => lines.push(format!("{EXTRA_IN_REFERENCE}{path}.({reference_value})")),
                }
                path.truncate(length);
            }
            for (key, scan_value) in scan.iter().filter(|(key, _)| !reference.contains_key(*key)) {
                lines.push(format!("{EXTRA_IN_SCAN}{path}.{key}.({scan_value})"));
            }
        }
        (Value::Array(reference), Value::Array(scan)) => diff_arrays(reference, scan, path, lines),
        (reference, scan) => {
            if reference != scan {
                lines.push(format!("{MISMATCH}{path}.({reference} != {scan})"));
            }
        }
    }
}

fn diff_arrays(reference: &[Value], scan: &[Value], path: &mut String, lines: &mut Vec<String>) {
    // order and position do not matter: take out the elements both sides have
    let mut scan_by_content: HashMap<String, VecDeque<usize>> = HashMap::new();
    for (index, element) in scan.iter().enumerate() {
        scan_by_content.entry(canonical(element)).or_default().push_back(index);
    }
    let mut only_reference = Vec::new();
    for (index, element) in reference.iter().enumerate() {
        match scan_by_content.get_mut(&canonical(element)).and_then(VecDeque::pop_front) {
            Some(_) => {}
            None => only_reference.push(index),
        }
    }
    let mut only_scan: Vec<usize> = scan_by_content.into_values().flatten().collect();
    only_scan.sort_unstable();
    if only_reference.is_empty() && only_scan.is_empty() {
        return;
    }

    // scan results: pair the remaining entries by filepath and descend into each pair
    let mut by_filepath: HashMap<&str, VecDeque<usize>> = HashMap::new();
    let pair_by_filepath = reference.iter().chain(scan).all(|element| filepath(element).is_some());
    if pair_by_filepath {
        for &index in &only_scan {
            by_filepath.entry(filepath(&scan[index]).unwrap_or_default()).or_default().push_back(index);
        }
    }

    let length = path.len();
    for index in only_reference {
        path.push_str(&format!(".[{index}]"));
        let partner = if pair_by_filepath {
            by_filepath.get_mut(filepath(&reference[index]).unwrap_or_default()).and_then(VecDeque::pop_front)
        } else {
            None
        };
        match partner {
            Some(scan_index) => {
                only_scan.retain(|&i| i != scan_index);
                diff(&reference[index], &scan[scan_index], path, lines);
            }
            None => lines.push(format!("{EXTRA_IN_REFERENCE}{path}.({})", reference[index])),
        }
        path.truncate(length);
    }
    for index in only_scan {
        lines.push(format!("{EXTRA_IN_SCAN}{path}.[{index}].({})", scan[index]));
    }
}

fn filepath(element: &Value) -> Option<&str> {
    element.get("filepath")?.as_str()
}

/// A string that is equal for two values exactly when they are equal with arrays as multisets.
fn canonical(value: &Value) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

fn write_canonical(value: &Value, out: &mut String) {
    match value {
        Value::Array(elements) => {
            let mut parts: Vec<String> = elements.iter().map(canonical).collect();
            parts.sort_unstable();
            out.push('[');
            out.push_str(&parts.join(","));
            out.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_unstable_by(|a, b| a.0.cmp(b.0));
            out.push('{');
            for (position, (key, member)) in entries.into_iter().enumerate() {
                if position > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String(key.clone()).to_string());
                out.push(':');
                write_canonical(member, out);
            }
            out.push('}');
        }
        // -0.0 == 0.0 as numbers, but they print differently
        Value::Number(number) if number.as_f64() == Some(0.0) && number.is_f64() => out.push_str("0.0"),
        scalar => out.push_str(&scalar.to_string()),
    }
}

#[cfg(test)]
mod verdict_tests {
    use super::compare;
    use serde_json::{json, Value};
    use std::path::{Path, PathBuf};

    pub struct Rng(pub u64);
    impl Rng {
        pub fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        pub fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    #[derive(Clone)]
    pub enum Step {
        Key(String),
        Index(usize),
    }

    pub fn collect_paths(value: &Value, here: &mut Vec<Step>, out: &mut Vec<Vec<Step>>) {
        out.push(here.clone());
        match value {
            Value::Array(items) => {
                for (i, item) in items.iter().enumerate() {
                    here.push(Step::Index(i));
                    collect_paths(item, here, out);
                    here.pop();
                }
            }
            Value::Object(map) => {
                for (k, item) in map {
                    here.push(Step::Key(k.clone()));
                    collect_paths(item, here, out);
                    here.pop();
                }
            }
            _ => {}
        }
    }

    pub fn at<'a>(mut value: &'a mut Value, path: &[Step]) -> &'a mut Value {
        for step in path {
            value = match step {
                Step::Key(k) => value.get_mut(k.as_str()).unwrap(),
                Step::Index(i) => value.get_mut(*i).unwrap(),
            };
        }
        value
    }

    fn reverse_all(value: &mut Value) {
        match value {
            Value::Array(items) => {
                items.reverse();
                items.iter_mut().for_each(reverse_all);
            }
            Value::Object(map) => map.values_mut().for_each(reverse_all),
            _ => {}
        }
    }

    /// Picks the paths of nodes matching the predicate.
    fn pick(doc: &Value, rng: &mut Rng, wanted: impl Fn(&[Step], &Value) -> bool) -> Option<Vec<Step>> {
        let mut paths = Vec::new();
        collect_paths(doc, &mut Vec::new(), &mut paths);
        let mut doc = doc.clone();
        let candidates: Vec<Vec<Step>> = paths.into_iter().filter(|p| wanted(p, at(&mut doc, p))).collect();
        if candidates.is_empty() { None } else { Some(candidates[rng.below(candidates.len())].clone()) }
    }

    fn last_key_is(path: &[Step], name: &str) -> bool {
        matches!(path.last(), Some(Step::Key(k)) if k == name)
    }

    /// One random change of the kind the reference check should notice (or, for reordering, not).
    pub fn mutate(doc: &Value, rng: &mut Rng) -> Value {
        let mut out = doc.clone();
        let non_empty_array = |_: &[Step], v: &Value| v.as_array().is_some_and(|a| !a.is_empty());
        match rng.below(18) {
            0 => {
                if let Some(p) = pick(doc, rng, non_empty_array) {
                    let array = at(&mut out, &p).as_array_mut().unwrap();
                    let i = rng.below(array.len());
                    array.remove(i);
                }
            }
            1 => {
                if let Some(p) = pick(doc, rng, non_empty_array) {
                    let array = at(&mut out, &p).as_array_mut().unwrap();
                    let i = rng.below(array.len());
                    let copy = array[i].clone();
                    array.insert(i, copy);
                }
            }
            2 => {
                if let Some(p) = pick(doc, rng, non_empty_array) {
                    at(&mut out, &p).as_array_mut().unwrap().reverse();
                }
            }
            3 => reverse_all(&mut out),
            4 => {
                if let Some(p) = pick(doc, rng, |p, v| last_key_is(p, "line") && v.is_number()) {
                    let n = at(&mut out, &p).as_i64().unwrap_or(0);
                    *at(&mut out, &p) = json!(n + 1);
                }
            }
            5 | 6 => {
                let name = if rng.below(2) == 0 { "message" } else { "filepath" };
                if let Some(p) = pick(doc, rng, |p, v| last_key_is(p, name) && v.is_string()) {
                    let text = format!("{}x", at(&mut out, &p).as_str().unwrap());
                    *at(&mut out, &p) = json!(text);
                }
            }
            7 => match &mut out {
                Value::Array(entries) if !entries.is_empty() => {
                    let i = rng.below(entries.len());
                    entries.remove(i);
                }
                Value::Object(map) if !map.is_empty() => {
                    let key = map.keys().nth(rng.below(map.len())).unwrap().clone();
                    map.shift_remove(&key);
                }
                _ => {}
            },
            8 => {
                if let Some(p) = pick(doc, rng, |_, v| v.get("warning").is_some() && v.get("dangerous").is_some()) {
                    let object = at(&mut out, &p).as_object_mut().unwrap();
                    let warning = object["warning"].take();
                    let dangerous = std::mem::replace(&mut object["dangerous"], warning);
                    object["warning"] = dangerous;
                }
            }
            9 => {
                if let Some(p) = pick(doc, rng, |_, v| v.is_array()) {
                    *at(&mut out, &p) = [json!({}), json!(1), json!("x"), json!(null), json!(true)][rng.below(5)].clone();
                }
            }
            10 => out = [json!([]), json!({}), json!(null), json!("x"), json!(0)][rng.below(5)].clone(),
            11 => {
                if let Some(p) = pick(doc, rng, non_empty_array) {
                    let array = at(&mut out, &p).as_array_mut().unwrap();
                    let i = rng.below(array.len());
                    if rng.below(2) == 0 { array[i] = Value::Null } else { array.insert(i, Value::Null) }
                }
            }
            12 => {
                if let Some(p) = pick(doc, rng, |_, v| v.is_i64() || v.is_u64()) {
                    let n = at(&mut out, &p).as_f64().unwrap();
                    *at(&mut out, &p) = json!(n);
                }
            }
            13 => {
                if let Some(p) = pick(doc, rng, |_, v| v.as_array().is_some_and(|a| a.len() > 1)) {
                    let array = at(&mut out, &p).as_array_mut().unwrap();
                    let (i, j) = (rng.below(array.len()), rng.below(array.len()));
                    array.swap(i, j);
                }
            }
            14 => {
                if let Some(p) = pick(doc, rng, |_, v| v.as_object().is_some_and(|o| !o.is_empty())) {
                    let object = at(&mut out, &p).as_object_mut().unwrap();
                    let key = object.keys().nth(rng.below(object.len())).unwrap().clone();
                    object.shift_remove(&key);
                }
            }
            15 => {
                if let Some(p) = pick(doc, rng, |p, _| !p.is_empty()) {
                    *at(&mut out, &p) = [json!(null), json!(false), json!(7), json!("y"), json!([]), json!({"a": 1})][rng.below(6)].clone();
                }
            }
            16 => {
                // an extra key on an object
                if let Some(p) = pick(doc, rng, |_, v| v.is_object()) {
                    at(&mut out, &p).as_object_mut().unwrap().insert("extra".into(), json!([1, 2]));
                }
            }
            _ => {
                // two mutations in a row
                let first = mutate(doc, rng);
                return mutate(&first, rng);
            }
        }
        out
    }

    fn json_files(dir: &Path, out: &mut Vec<PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else { return };
        let mut entries: Vec<_> = entries.flatten().collect();
        entries.sort_by_key(|e| e.path());
        for entry in entries {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if path.is_dir() {
                if name != "node_modules" && name != ".git" {
                    json_files(&path, out);
                }
            } else if path.extension().is_some_and(|e| e == "json") {
                out.push(path);
            }
        }
    }

    /// Reference documents of the repository, compared with themselves and with mutated copies.
    pub fn pairs(per_file: usize) -> Vec<(Value, Value)> {
        let mut files = Vec::new();
        json_files(&Path::new(env!("CARGO_MANIFEST_DIR")).join("tests"), &mut files);
        let mut rng = Rng(0x2545_F491_4F6C_DD1D);
        let mut pairs = Vec::new();
        for path in files {
            let Ok(doc) = serde_json::from_slice::<Value>(&std::fs::read(&path).unwrap()) else { continue };
            pairs.push((doc.clone(), doc.clone()));
            for _ in 0..per_file {
                let changed = mutate(&doc, &mut rng);
                match rng.below(4) {
                    0 => pairs.push((doc.clone(), changed)),
                    1 => pairs.push((changed, doc.clone())),
                    2 => pairs.push((changed.clone(), mutate(&doc, &mut rng))),
                    _ => pairs.push((doc.clone(), mutate(&changed, &mut rng))),
                }
            }
        }
        pairs
    }

    /// Equal with arrays as multisets, written naively as the definition says.
    pub fn naive_equal(a: &Value, b: &Value) -> bool {
        match (a, b) {
            (Value::Object(a), Value::Object(b)) => {
                a.len() == b.len() && a.iter().all(|(k, v)| b.get(k).is_some_and(|w| naive_equal(v, w)))
            }
            (Value::Array(a), Value::Array(b)) => {
                let mut free: Vec<&Value> = b.iter().collect();
                a.len() == b.len()
                    && a.iter().all(|x| match free.iter().position(|y| naive_equal(x, y)) {
                        Some(i) => {
                            free.swap_remove(i);
                            true
                        }
                        None => false,
                    })
            }
            _ => a == b,
        }
    }

    #[test]
    fn report_is_empty_exactly_for_multiset_equal_documents() {
        let pairs = pairs(100);
        // the tracked references under tests/ give about 2,800 pairs, the same in every clone
        assert!(pairs.len() >= 1000, "{}", pairs.len());
        let mut equal = 0;
        for (reference, scan) in &pairs {
            let lines = compare(reference, scan);
            let expected = naive_equal(reference, scan);
            equal += expected as usize;
            assert_eq!(lines.is_empty(), expected, "{reference}\nvs\n{scan}\n{lines:?}");
        }
        assert!(equal > 0 && equal < pairs.len());
    }
}

#[cfg(test)]
mod tests {
    use super::compare;
    use serde_json::{json, Value};

    fn finding(line: u32, issue: &str) -> Value {
        json!({"message": "unsafe expression, use braces `{ .. }`", "issue_location": issue, "context": "expr 1 + 1", "line": line})
    }

    fn entry(filepath: &str, warning: Vec<Value>, dangerous: Vec<Value>) -> Value {
        json!({"filepath": filepath, "warning": warning, "dangerous": dangerous})
    }

    const F1: &str = r#"{"message":"unsafe expression, use braces `{ .. }`","issue_location":"+","context":"expr 1 + 1","line":1}"#;
    const F2: &str = r#"{"message":"unsafe expression, use braces `{ .. }`","issue_location":"1","context":"expr 1 + 1","line":1}"#;

    #[test]
    fn equal_documents_in_different_order() {
        let reference = json!([
            entry("a.tcl", vec![finding(1, "+"), finding(1, "1")], vec![finding(2, "$x")]),
            entry("b.tcl", vec![], vec![]),
        ]);
        let scan = json!([
            entry("b.tcl", vec![], vec![]),
            entry("a.tcl", vec![finding(1, "1"), finding(1, "+")], vec![finding(2, "$x")]),
        ]);
        assert_eq!(compare(&reference, &scan), Vec::<String>::new());
        assert_eq!(compare(&reference, &reference), Vec::<String>::new());
    }

    #[test]
    fn extra_finding_in_scan() {
        let reference = json!([entry("a.tcl", vec![finding(1, "+")], vec![])]);
        let scan = json!([entry("a.tcl", vec![finding(1, "1"), finding(1, "+")], vec![])]);
        assert_eq!(compare(&reference, &scan), vec![format!("Extra in scan_results: .[0].warning.[0].({F2})")]);
    }

    #[test]
    fn extra_finding_in_reference() {
        let reference = json!([entry("a.tcl", vec![finding(1, "+")], vec![finding(1, "1")])]);
        let scan = json!([entry("a.tcl", vec![finding(1, "+")], vec![])]);
        assert_eq!(compare(&reference, &scan), vec![format!("Extra in reference: .[0].dangerous.[0].({F2})")]);
    }

    #[test]
    fn duplicates_count() {
        assert_eq!(compare(&json!([1, 1]), &json!([1])), vec!["Extra in reference: .[1].(1)"]);
        assert_eq!(compare(&json!([1]), &json!([1, 1])), vec!["Extra in scan_results: .[1].(1)"]);
    }

    #[test]
    fn changed_line_number_is_one_extra_on_each_side() {
        let reference = json!([entry("a.tcl", vec![finding(1, "+")], vec![])]);
        let scan = json!([entry("a.tcl", vec![finding(2, "+")], vec![])]);
        assert_eq!(
            compare(&reference, &scan),
            vec![
                format!("Extra in reference: .[0].warning.[0].({F1})"),
                format!("Extra in scan_results: .[0].warning.[0].({})", F1.replace("\"line\":1", "\"line\":2")),
            ]
        );
    }

    #[test]
    fn entry_only_in_reference() {
        let reference = json!([entry("a.tcl", vec![], vec![]), entry("gone.tcl", vec![finding(1, "+")], vec![])]);
        let scan = json!([entry("a.tcl", vec![], vec![])]);
        assert_eq!(
            compare(&reference, &scan),
            vec![format!(r#"Extra in reference: .[1].({{"filepath":"gone.tcl","warning":[{F1}],"dangerous":[]}})"#)]
        );
    }

    #[test]
    fn entry_only_in_scan() {
        let reference = json!([entry("a.tcl", vec![], vec![])]);
        let scan = json!([entry("a.tcl", vec![], vec![]), entry("new.tcl", vec![], vec![finding(1, "1")])]);
        assert_eq!(
            compare(&reference, &scan),
            vec![format!(r#"Extra in scan_results: .[1].({{"filepath":"new.tcl","warning":[],"dangerous":[{F2}]}})"#)]
        );
    }

    #[test]
    fn entries_are_paired_by_filepath() {
        // the index is the position in the reference, or in the scan for entries only the scan has
        let reference = json!([
            {"filepath": "a.tcl", "warning": [], "note": 1},
            {"filepath": "b.tcl", "warning": [], "note": 1},
        ]);
        let scan = json!([
            {"filepath": "c.tcl", "warning": [], "note": 1},
            {"filepath": "b.tcl", "warning": [], "note": 2},
            {"filepath": "a.tcl", "warning": [], "note": 1},
        ]);
        assert_eq!(
            compare(&reference, &scan),
            vec![
                "Mismatch (reference != scan): .[1].note.(1 != 2)".to_string(),
                r#"Extra in scan_results: .[0].({"filepath":"c.tcl","warning":[],"note":1})"#.to_string(),
            ]
        );
    }

    #[test]
    fn duplicate_filepaths_that_match_are_not_reported() {
        let reference = json!([{"filepath": "a", "n": 1}, {"filepath": "a", "n": 2}]);
        let scan = json!([{"filepath": "a", "n": 2}, {"filepath": "a", "n": 1}]);
        assert!(compare(&reference, &scan).is_empty());
    }

    #[test]
    fn stdin_style_single_object() {
        let reference = json!({"warning": [finding(1, "+")], "dangerous": []});
        let scan = json!({"warning": [], "dangerous": [finding(1, "1")], "extra": true});
        assert_eq!(
            compare(&reference, &scan),
            vec![
                format!("Extra in reference: .warning.[0].({F1})"),
                format!("Extra in scan_results: .dangerous.[0].({F2})"),
                "Extra in scan_results: .extra.(true)".to_string(),
            ]
        );
    }

    #[test]
    fn object_key_only_on_one_side() {
        let lines = compare(&json!({"a": 1, "b": [2]}), &json!({"a": 1, "c": null}));
        assert_eq!(lines, vec!["Extra in reference: .b.([2])", "Extra in scan_results: .c.(null)"]);
    }

    #[test]
    fn type_mismatch() {
        assert_eq!(
            compare(&json!({"a": [1]}), &json!({"a": {"b": 1}})),
            vec![r#"Mismatch (reference != scan): .a.([1] != {"b":1})"#]
        );
        assert_eq!(compare(&json!([]), &json!({})), vec!["Mismatch (reference != scan): .([] != {})"]);
        assert_eq!(compare(&json!(1), &json!(1.0)), vec!["Mismatch (reference != scan): .(1 != 1.0)"]);
        assert_eq!(compare(&json!("a"), &json!(null)), vec![r#"Mismatch (reference != scan): .("a" != null)"#]);
    }

    #[test]
    fn non_result_json() {
        assert_eq!(
            compare(&json!([1, 2, 2, "x"]), &json!([2, "x", 3])),
            vec!["Extra in reference: .[0].(1)", "Extra in reference: .[2].(2)", "Extra in scan_results: .[2].(3)"]
        );
        assert!(compare(&json!({"b": [1, [2, 3]], "a": null}), &json!({"a": null, "b": [[3, 2], 1]})).is_empty());
        assert!(compare(&json!(0.0), &json!(-0.0)).is_empty());
        assert_eq!(compare(&json!("a"), &json!("b")), vec![r#"Mismatch (reference != scan): .("a" != "b")"#]);
    }
}
