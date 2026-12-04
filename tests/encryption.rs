//! Password-protected documents, opened with their password.
//!
//! `tests/data/numbers-password.numbers`, a table of three made-up contacts written by numbers-parser
//! 4.22, is protected with the password `fixture-only`.

use std::path::Path;

use iwork::table::CellValue;
use iwork::{Document, Error, Package};

fn package(name: &str) -> Package {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data").join(name);
    Package::from_bytes(&std::fs::read(path).expect("the fixture")).expect("a package")
}

/// The text of every cell of the document's one table, by row.
fn rows(document: &Document) -> Vec<Vec<String>> {
    let tables = document.tables();
    let [table] = tables.as_slice() else { panic!("{} tables", tables.len()) };
    let mut rows: Vec<Vec<String>> = Vec::new();
    for cell in table.cells() {
        while rows.len() <= cell.row {
            rows.push(Vec::new());
        }
        let row = &mut rows[cell.row];
        while row.len() < cell.column {
            row.push(String::new());
        }
        row.push(match &cell.value {
            CellValue::Text(text) | CellValue::RichText(text) => text.clone(),
            other => format!("{other:?}"),
        });
    }
    rows
}

#[test]
fn a_protected_document_opens_with_its_password() {
    let mut protected = package("numbers-password.numbers");
    assert!(protected.is_encrypted());

    protected.decrypt("fixture-only").expect("its password");

    assert!(!protected.is_encrypted());
    assert_eq!(
        rows(&Document::from_package(protected).expect("a document")),
        [
            ["Name", "Email", "Outlet"],
            ["Ann Lee", "ann@example.com", "Daily Example"],
            ["Bo Chan", "bo@example.com", "Example FM"],
        ]
    );
}

#[test]
fn a_wrong_password_changes_nothing() {
    let mut protected = package("numbers-password.numbers");
    let before = protected.entries.clone();

    let refused = protected.decrypt("not-the-password");

    assert!(matches!(refused, Err(Error::WrongPassword { .. })), "{refused:?}");
    assert!(protected.entries == before);
}

#[test]
fn a_protected_document_without_its_password_is_refused_as_encrypted() {
    let refused = Document::from_package(package("numbers-password.numbers"));

    assert!(matches!(refused, Err(Error::Encrypted { .. })));
}

#[test]
fn a_document_without_a_password_is_left_as_it_is() {
    let mut plain = package("numbers-password.numbers");
    plain.decrypt("fixture-only").expect("its password");
    let before = plain.entries.clone();

    plain.decrypt("anything").expect("nothing to decrypt");

    assert!(plain.entries == before);
}
