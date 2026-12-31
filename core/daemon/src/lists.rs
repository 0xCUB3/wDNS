//! Downloading the selected lists and building the snapshot, as the Mac
//! extension's ListBuilder does: a list is downloaded when it's missing,
//! its address changed or it's older than the update interval, and the
//! snapshot is rebuilt when anything it's built from changed.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;
use wdns_core::build::{build, BuildRequest, ListInput};
use wdns_core::settings::Settings;

const CATALOG: &str = include_str!("../../../catalog/dns-lists.json");
const EXCEPTIONS: &str = include_str!("../../../catalog/compat-exceptions.json");
const MAX_LIST_BYTES: u64 = 50 * 1024 * 1024;

#[derive(Deserialize, Serialize, Clone, Debug)]
pub struct CatalogList {
    pub id: String,
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub mirrors: Vec<String>,
    #[serde(default)]
    pub recommended: bool,
    #[serde(default)]
    pub maintainer: String,
    #[serde(default)]
    pub license: String,
}

pub fn catalog() -> Vec<CatalogList> {
    #[derive(Deserialize)]
    struct File {
        lists: Vec<CatalogList>,
    }
    serde_json::from_str::<File>(CATALOG).map(|f| f.lists).unwrap_or_default()
}

fn exceptions() -> Vec<String> {
    #[derive(Deserialize)]
    struct Exception {
        domain: String,
    }
    #[derive(Deserialize)]
    struct File {
        exceptions: Vec<Exception>,
    }
    serde_json::from_str::<File>(EXCEPTIONS).map(|f| f.exceptions.into_iter().map(|e| e.domain).collect()).unwrap_or_default()
}

/// A list on disk.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct ListInfo {
    pub id: String,
    pub url: String,
    /// Unix seconds of the last successful check (200 or 304).
    pub updated: u64,
    pub bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_modified: Option<String>,
    /// Unix seconds when the list body was last downloaded (200).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_updated: Option<u64>,
}

fn header_value(headers: &ureq::http::HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
}

fn conditional_headers(existing: Option<&ListInfo>, url: &str, file_exists: bool) -> (Option<String>, Option<String>) {
    match existing {
        Some(info) if file_exists && info.url == url => (
            info.etag.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(String::from),
            info.last_modified.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(String::from),
        ),
        _ => (None, None),
    }
}

/// Everything a snapshot is built from. A change rebuilds it.
#[derive(Serialize, Deserialize, PartialEq, Debug)]
struct Inputs {
    lists: Vec<(String, String, u64)>,
    blocked: Vec<String>,
    allowed: Vec<String>,
    exceptions: Vec<String>,
}

pub struct Lists {
    dir: PathBuf,
    error: Mutex<Option<String>>,
    running: Mutex<()>,
    agent: ureq::Agent,
}

impl Lists {
    pub fn new(dir: &Path) -> Lists {
        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(120)))
            .user_agent("wDNS")
            .build()
            .into();
        Lists { dir: dir.to_path_buf(), error: Mutex::new(None), running: Mutex::new(()), agent }
    }

    pub fn snapshot_path(&self) -> PathBuf {
        self.dir.join("snapshot.wdns")
    }

    fn list_dir(&self) -> PathBuf {
        self.dir.join("lists")
    }

    fn info_path(&self, id: &str) -> PathBuf {
        self.list_dir().join(format!("{id}.json"))
    }

    fn text_path(&self, id: &str) -> PathBuf {
        self.list_dir().join(format!("{id}.txt"))
    }

    fn info(&self, id: &str) -> Option<ListInfo> {
        serde_json::from_slice(&std::fs::read(self.info_path(id)).ok()?).ok()
    }

    pub fn infos(&self) -> Vec<ListInfo> {
        let mut ids: Vec<String> = std::fs::read_dir(self.list_dir())
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| e.file_name().to_str()?.strip_suffix(".json").map(String::from))
            .collect();
        ids.sort();
        ids.iter().filter_map(|id| self.info(id)).collect()
    }

    pub fn error(&self) -> Option<String> {
        self.error.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// The primary address of a selected list: the catalog's, or one the user added.
    pub fn url(id: &str, settings: &Settings) -> Option<String> {
        Self::urls(id, settings).into_iter().next()
    }

    /// Primary address followed by any fallback mirrors for a catalog list, or the user's custom URL.
    pub fn urls(id: &str, settings: &Settings) -> Vec<String> {
        if let Some(l) = catalog().into_iter().find(|l| l.id == id) {
            let mut out = vec![l.url];
            out.extend(l.mirrors);
            return out;
        }
        settings.custom_lists.iter().find(|l| l.id == id).map(|l| vec![l.url.clone()]).unwrap_or_default()
    }

    fn touch_unchanged(&self, prev: &ListInfo, headers: &ureq::http::HeaderMap) -> Result<ListInfo, String> {
        let info = ListInfo {
            id: prev.id.clone(),
            url: prev.url.clone(),
            updated: crate::clock::now().now,
            bytes: prev.bytes,
            etag: header_value(headers, "etag").or_else(|| prev.etag.clone()),
            last_modified: header_value(headers, "last-modified").or_else(|| prev.last_modified.clone()),
            content_updated: Some(prev.content_updated.unwrap_or(prev.updated)),
        };
        crate::paths::write_json(&self.info_path(&prev.id), &info).map_err(|e| e.to_string())?;
        Ok(info)
    }

    fn download(&self, id: &str, url: &str, existing: Option<&ListInfo>) -> Result<ListInfo, String> {
        if !url.starts_with("https://") {
            return Err(format!("{url}: only https lists are downloaded"));
        }
        let mut req = self.agent.get(url);
        let (if_none_match, if_modified_since) = conditional_headers(existing, url, self.text_path(id).exists());
        if let Some(tag) = if_none_match.as_deref() {
            req = req.header("If-None-Match", tag);
        }
        if let Some(modified) = if_modified_since.as_deref() {
            req = req.header("If-Modified-Since", modified);
        }
        let mut response = req.call().map_err(|e| format!("{url}: {e}"))?;
        if response.status().as_u16() == 304 {
            return match existing {
                Some(prev) if self.text_path(id).exists() => self.touch_unchanged(prev, response.headers()),
                _ => Err(format!("{url}: HTTP 304 without cached list")),
            };
        }
        let etag = header_value(response.headers(), "etag");
        let last_modified = header_value(response.headers(), "last-modified");
        let body = response
            .body_mut()
            .with_config()
            .limit(MAX_LIST_BYTES)
            .read_to_vec()
            .map_err(|e| format!("{url}: {e}"))?;
        std::fs::create_dir_all(self.list_dir()).map_err(|e| e.to_string())?;
        let tmp = self.text_path(id).with_extension("tmp");
        std::fs::write(&tmp, &body).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, self.text_path(id)).map_err(|e| e.to_string())?;
        let now = crate::clock::now().now;
        let info = ListInfo {
            id: id.into(),
            url: url.into(),
            updated: now,
            bytes: body.len() as u64,
            etag,
            last_modified,
            content_updated: Some(now),
        };
        crate::paths::write_json(&self.info_path(id), &info).map_err(|e| e.to_string())?;
        Ok(info)
    }

    /// Returns whether a new snapshot was written.
    pub fn sync(&self, settings: &Settings, force: bool) -> Result<bool, String> {
        // One sync at a time.
        let _running = self.running.lock().unwrap_or_else(|e| e.into_inner());
        let interval = u64::from(settings.update_interval_hours.max(1)) * 3600;
        let now = crate::clock::now().now;
        let mut errors = vec![];
        for id in &settings.selected_lists {
            let urls = Lists::urls(id, settings);
            let Some(primary) = urls.first() else { continue };
            let existing = self.info(id);
            let due = match &existing {
                Some(info) => {
                    force
                        || !urls.contains(&info.url)
                        || now.saturating_sub(info.updated) > interval
                        || (&info.url != primary && now.saturating_sub(info.updated) > 3600)
                        || !self.text_path(id).exists()
                }
                None => true,
            };
            if due {
                let mut last_err = None;
                for url in &urls {
                    match self.download(id, url, existing.as_ref()) {
                        Ok(_) => {
                            last_err = None;
                            break;
                        }
                        Err(e) => last_err = Some(e),
                    }
                }
                if let Some(e) = last_err {
                    errors.push(e);
                }
            }
        }
        let inputs = Inputs {
            lists: settings
                .selected_lists
                .iter()
                .filter_map(|id| self.info(id).map(|i| (id.clone(), i.url, i.content_updated.unwrap_or(i.updated))))
                .collect(),
            blocked: settings.blocked.clone(),
            allowed: settings.allowed.clone(),
            exceptions: if settings.exceptions_enabled {
                exceptions().into_iter().filter(|d| !settings.disabled_exceptions.contains(d)).collect()
            } else {
                vec![]
            },
        };
        let inputs_path = self.dir.join("inputs.json");
        let previous: Option<Inputs> = std::fs::read(&inputs_path).ok().and_then(|b| serde_json::from_slice(&b).ok());
        let rebuilt = if previous.as_ref() != Some(&inputs) || !self.snapshot_path().exists() {
            let request = BuildRequest {
                // Newer than any snapshot before it, so the matcher takes it.
                generation: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(1, |d| d.as_millis() as u64),
                lists: inputs
                    .lists
                    .iter()
                    .map(|(id, _, _)| ListInput { id: id.clone(), path: Some(self.text_path(id).to_string_lossy().into()), text: None })
                    .collect(),
                user_block: inputs.blocked.clone(),
                user_allow: inputs.allowed.clone(),
                exceptions: inputs.exceptions.clone(),
                apps: vec![],
                output: self.snapshot_path().to_string_lossy().into(),
            };
            build(&request)?;
            crate::paths::write_json(&inputs_path, &inputs).map_err(|e| e.to_string())?;
            true
        } else {
            false
        };
        for e in &errors {
            eprintln!("wdnsd: {e}");
        }
        *self.error.lock().unwrap_or_else(|e| e.into_inner()) = (!errors.is_empty()).then(|| errors.join("; "));
        Ok(rebuilt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_catalog_and_exceptions_are_built_in() {
        assert!(catalog().iter().any(|l| l.id == "hagezi-pro" && l.url.starts_with("https://")));
        assert!(exceptions().len() >= 10);
    }

    #[test]
    fn a_list_on_disk_builds_a_snapshot_once() {
        let dir = tempfile::tempdir().unwrap();
        let lists = Lists::new(dir.path());
        std::fs::create_dir_all(lists.list_dir()).unwrap();
        std::fs::write(lists.text_path("mine"), "ads.example\n").unwrap();
        let info = ListInfo {
            id: "mine".into(),
            url: "https://example.net/l.txt".into(),
            updated: crate::clock::now().now,
            bytes: 12,
            etag: None,
            last_modified: None,
            content_updated: None,
        };
        crate::paths::write_json(&lists.info_path("mine"), &info).unwrap();
        let settings = Settings {
            selected_lists: vec!["mine".into()],
            custom_lists: vec![wdns_core::settings::CustomList { id: "mine".into(), url: info.url.clone() }],
            ..Default::default()
        };
        assert!(lists.sync(&settings, false).unwrap(), "first sync builds");
        assert!(!lists.sync(&settings, false).unwrap(), "nothing changed");
        let m = wdns_core::snapshot::Matcher::new();
        m.swap_to_path(&lists.snapshot_path());
        assert!(m.current().unwrap().lookup("x.ads.example", "", true, false).is_block());
    }

    #[test]
    fn not_modified_preserves_list_file_and_skips_snapshot_rebuild() {
        let dir = tempfile::tempdir().unwrap();
        let lists = Lists::new(dir.path());
        std::fs::create_dir_all(lists.list_dir()).unwrap();
        let body = b"ads.example\n";
        std::fs::write(lists.text_path("mine"), body).unwrap();
        let old_time = 1_700_000_000;
        let info = ListInfo {
            id: "mine".into(),
            url: "https://example.net/l.txt".into(),
            updated: old_time,
            bytes: body.len() as u64,
            etag: Some("\"v1\"".into()),
            last_modified: Some("Wed, 01 Jan 2025 00:00:00 GMT".into()),
            content_updated: None,
        };
        crate::paths::write_json(&lists.info_path("mine"), &info).unwrap();
        let settings = Settings {
            selected_lists: vec!["mine".into()],
            custom_lists: vec![wdns_core::settings::CustomList { id: "mine".into(), url: info.url.clone() }],
            ..Default::default()
        };

        // Conditional headers are sent only when URL matches and cached file exists.
        assert_eq!(
            conditional_headers(Some(&info), &info.url, true),
            (Some("\"v1\"".into()), Some("Wed, 01 Jan 2025 00:00:00 GMT".into()))
        );
        assert_eq!(conditional_headers(Some(&info), &info.url, false), (None, None));
        assert_eq!(conditional_headers(Some(&info), "https://example.net/other.txt", true), (None, None));

        // Legacy ListInfo without optional fields deserializes cleanly.
        let legacy: ListInfo = serde_json::from_str(r#"{"id":"mine","url":"https://example.net/l.txt","updated":10,"bytes":12}"#).unwrap();
        assert_eq!(legacy.etag, None);
        assert_eq!(legacy.last_modified, None);
        assert_eq!(legacy.content_updated, None);

        // First sync builds snapshot; 304 updates `updated` without rewriting list or rebuilding snapshot.
        assert!(lists.sync(&settings, false).unwrap());
        let snap_before = std::fs::read(lists.snapshot_path()).unwrap();
        let mut headers = ureq::http::HeaderMap::new();
        headers.insert("etag", "\"v1-new\"".parse().unwrap());
        let touched = lists.touch_unchanged(&info, &headers).unwrap();
        assert!(touched.updated > old_time);
        assert_eq!(touched.content_updated, Some(old_time));
        assert_eq!(touched.etag.as_deref(), Some("\"v1-new\""));
        assert_eq!(touched.last_modified, info.last_modified);
        assert_eq!(std::fs::read(lists.text_path("mine")).unwrap(), body);
        assert!(!lists.sync(&settings, false).unwrap(), "304 bump must not rebuild snapshot");
        assert_eq!(std::fs::read(lists.snapshot_path()).unwrap(), snap_before);
    }
}
