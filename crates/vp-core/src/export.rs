//! Vault export formats (pure, no I/O): lossless VisiPass JSON and RFC 4180 CSV.
//!
//! Secret bytes stay inside `Zeroizing<Vec<u8>>` buffers and are written directly
//! to a private (0600) file by `visipassd`; only [`Summary`] ever returns to `vp`.

use crate::Failure;
use crate::model::{Field, SectionRef, UrlEntry};
use crate::secret::Secret;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Format {
    #[default]
    Json,
    Csv,
}

impl Format {
    pub fn as_str(self) -> &'static str {
        match self {
            Format::Json => "json",
            Format::Csv => "csv",
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Options {
    pub vault: Option<String>,
    pub format: Format,
    pub include_archived: bool,
    pub include_passkeys: bool,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportPasskey {
    pub credential_id: String,
    pub rp_id: String,
    pub user_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_handle: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub private_key: Option<Secret>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportItem {
    pub id: String,
    pub title: String,
    pub category: String,
    pub tags: Vec<String>,
    pub urls: Vec<UrlEntry>,
    pub favorite: bool,
    pub archived: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sections: Vec<SectionRef>,
    pub fields: Vec<Field>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub passkeys: Vec<ExportPasskey>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportVault {
    pub id: String,
    pub name: String,
    pub items: Vec<ExportItem>,
}

#[derive(Clone, Debug)]
pub struct Bundle {
    pub exported_at: String,
    pub vaults: Vec<ExportVault>,
    pub archived_skipped: usize,
}

/// Non-secret receipt returned after writing an export file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Summary {
    pub format: Format,
    pub vaults: usize,
    pub items: usize,
    pub archived: usize,
    pub archived_skipped: usize,
    pub passkeys_included: usize,
    pub passkeys_excluded: usize,
}

impl Bundle {
    pub fn summary(&self, format: Format) -> Summary {
        let items: usize = self.vaults.iter().map(|v| v.items.len()).sum();
        let archived: usize = self
            .vaults
            .iter()
            .flat_map(|v| &v.items)
            .filter(|i| i.archived)
            .count();
        let passkeys_included: usize = match format {
            Format::Json => self
                .vaults
                .iter()
                .flat_map(|v| &v.items)
                .flat_map(|i| &i.passkeys)
                .filter(|p| p.private_key.is_some())
                .count(),
            Format::Csv => 0,
        };
        let passkeys_excluded: usize = match format {
            Format::Json => self
                .vaults
                .iter()
                .flat_map(|v| &v.items)
                .flat_map(|i| &i.passkeys)
                .filter(|p| p.private_key.is_none())
                .count(),
            Format::Csv => self
                .vaults
                .iter()
                .flat_map(|v| &v.items)
                .map(|i| i.passkeys.len())
                .sum(),
        };
        Summary {
            format,
            vaults: self.vaults.len(),
            items,
            archived,
            archived_skipped: self.archived_skipped,
            passkeys_included,
            passkeys_excluded,
        }
    }

    pub fn render(&self, format: Format) -> Result<Zeroizing<Vec<u8>>, Failure> {
        match format {
            Format::Json => render_json(self),
            Format::Csv => Ok(render_csv(self)),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct JsonDocument<'a> {
    format: &'static str,
    version: u32,
    exported_at: &'a str,
    vaults: &'a [ExportVault],
}

pub fn render_json(bundle: &Bundle) -> Result<Zeroizing<Vec<u8>>, Failure> {
    let doc = JsonDocument {
        format: "visipass-export",
        version: 1,
        exported_at: &bundle.exported_at,
        vaults: &bundle.vaults,
    };
    let mut bytes = serde_json::to_vec_pretty(&doc)
        .map_err(|_| Failure::new("Could not encode the vault export"))?;
    bytes.push(b'\n');
    Ok(Zeroizing::new(bytes))
}

fn csv_escape(out: &mut String, value: &str) {
    if value.contains([',', '"', '\n', '\r']) {
        out.push('"');
        for ch in value.chars() {
            if ch == '"' {
                out.push('"');
            }
            out.push(ch);
        }
        out.push('"');
    } else {
        out.push_str(value);
    }
}

fn push_row(out: &mut String, cols: &[&str]) {
    for (i, col) in cols.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        csv_escape(out, col);
    }
    out.push('\n');
}

pub fn render_csv(bundle: &Bundle) -> Zeroizing<Vec<u8>> {
    let mut out = String::from("title,url,username,password,otpauth,notes,vault,category,tags\n");
    for vault in &bundle.vaults {
        for item in &vault.items {
            let url = item
                .urls
                .iter()
                .find(|u| u.primary)
                .or_else(|| item.urls.first())
                .map(|u| u.href.as_str())
                .unwrap_or("");
            fn value_of(f: &Field) -> &str {
                f.value
                    .as_ref()
                    .map(|v| v.expose())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("")
            }
            let username_idx = item
                .fields
                .iter()
                .position(|f| f.purpose.as_deref() == Some("USERNAME") || f.id == "username");
            let password_idx = item
                .fields
                .iter()
                .position(|f| {
                    f.purpose.as_deref() == Some("PASSWORD")
                        || f.id == "password"
                        || f.id == "credential"
                })
                .filter(|idx| Some(*idx) != username_idx);
            let otp_idx = item.fields.iter().position(|f| f.kind == "OTP");
            let notes_idx = item
                .fields
                .iter()
                .position(|f| f.purpose.as_deref() == Some("NOTES") || f.id == "notesPlain");

            let username = username_idx
                .map(|i| value_of(&item.fields[i]))
                .unwrap_or("");
            let password = password_idx
                .map(|i| value_of(&item.fields[i]))
                .unwrap_or("");
            let otpauth = otp_idx.map(|i| value_of(&item.fields[i])).unwrap_or("");

            let mut notes = notes_idx
                .map(|i| value_of(&item.fields[i]).to_string())
                .unwrap_or_default();
            for (idx, field) in item.fields.iter().enumerate() {
                if [username_idx, password_idx, otp_idx, notes_idx].contains(&Some(idx)) {
                    continue;
                }
                let val = value_of(field);
                if val.is_empty() {
                    continue;
                }
                if !notes.is_empty() {
                    notes.push('\n');
                }
                notes.push_str(&field.display_label());
                notes.push_str(": ");
                notes.push_str(val);
            }
            let tags = item.tags.join("; ");
            push_row(
                &mut out,
                &[
                    &item.title,
                    url,
                    username,
                    password,
                    otpauth,
                    &notes,
                    &vault.name,
                    &item.category,
                    &tags,
                ],
            );
        }
    }
    Zeroizing::new(out.into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_bundle() -> Bundle {
        Bundle {
            exported_at: "2026-12-29T12:00:00Z".into(),
            vaults: vec![ExportVault {
                id: "v1".into(),
                name: "Personal".into(),
                items: vec![ExportItem {
                    id: "i1".into(),
                    title: "Example, \"Main\"".into(),
                    category: "LOGIN".into(),
                    tags: vec!["work".into(), "prod".into()],
                    urls: vec![UrlEntry {
                        href: "https://example.com".into(),
                        label: None,
                        primary: true,
                    }],
                    favorite: true,
                    archived: false,
                    created_at: Some("2026-01-01T00:00:00Z".into()),
                    updated_at: Some("2026-02-01T00:00:00Z".into()),
                    sections: vec![],
                    fields: vec![
                        Field {
                            id: "username".into(),
                            label: Some("username".into()),
                            kind: "STRING".into(),
                            purpose: Some("USERNAME".into()),
                            section: None,
                            value: Some(Secret::new("alice".into())),
                            reference: None,
                        },
                        Field {
                            id: "password".into(),
                            label: Some("password".into()),
                            kind: "CONCEALED".into(),
                            purpose: Some("PASSWORD".into()),
                            section: None,
                            value: Some(Secret::new("s3cr3t,with\"quote".into())),
                            reference: None,
                        },
                        Field {
                            id: "otp".into(),
                            label: Some("one-time password".into()),
                            kind: "OTP".into(),
                            purpose: None,
                            section: None,
                            value: Some(Secret::new(
                                "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP".into(),
                            )),
                            reference: None,
                        },
                        Field {
                            id: "notesPlain".into(),
                            label: Some("notesPlain".into()),
                            kind: "STRING".into(),
                            purpose: Some("NOTES".into()),
                            section: None,
                            value: Some(Secret::new("line 1\nline 2".into())),
                            reference: None,
                        },
                        Field {
                            id: "custom1".into(),
                            label: Some("Account ID".into()),
                            kind: "STRING".into(),
                            purpose: None,
                            section: None,
                            value: Some(Secret::new("acct-99".into())),
                            reference: None,
                        },
                    ],
                    passkeys: vec![ExportPasskey {
                        credential_id: "cred1".into(),
                        rp_id: "example.com".into(),
                        user_name: "alice".into(),
                        created_at: None,
                        user_handle: None,
                        user_display_name: None,
                        private_key: None,
                    }],
                }],
            }],
            archived_skipped: 2,
        }
    }

    #[test]
    fn json_export_is_versioned_and_preserves_fields() {
        let bundle = sample_bundle();
        let bytes = bundle.render(Format::Json).unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(parsed["format"], "visipass-export");
        assert_eq!(parsed["version"], 1);
        assert_eq!(parsed["vaults"][0]["name"], "Personal");
        assert_eq!(
            parsed["vaults"][0]["items"][0]["fields"]
                .as_array()
                .unwrap()
                .len(),
            5
        );
        assert!(
            parsed["vaults"][0]["items"][0]["passkeys"][0]
                .get("privateKey")
                .is_none()
        );
        let summary = bundle.summary(Format::Json);
        assert_eq!(summary.items, 1);
        assert_eq!(summary.archived_skipped, 2);
        assert_eq!(summary.passkeys_excluded, 1);
        assert_eq!(summary.passkeys_included, 0);
    }

    #[test]
    fn csv_export_escapes_rfc4180_and_appends_extra_fields_to_notes() {
        let bundle = sample_bundle();
        let bytes = bundle.render(Format::Csv).unwrap();
        let csv = std::str::from_utf8(&bytes).unwrap();
        assert!(csv.starts_with("title,url,username,password,otpauth,notes,vault,category,tags\n"));
        assert!(csv.contains("\"Example, \"\"Main\"\"\""));
        assert!(csv.contains("\"s3cr3t,with\"\"quote\""));
        assert!(csv.contains("\"line 1\nline 2\nAccount ID: acct-99\""));
        assert!(csv.contains("work; prod"));
    }
}
