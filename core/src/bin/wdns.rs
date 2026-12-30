//! Developer CLI for wdns-core.
//!
//!   wdns report <list>...        counts per accept, ignore and reject reason
//!   wdns build <request.json>    build a snapshot (same JSON as wdns_build)
//!   wdns bench <snapshot> <names-file> [rounds]
//!                                lookup time and resident memory
//!   wdns bloom <superset> <list>...
//!                                the phone's filter build and verification
//!                                (peak memory: run under /usr/bin/time -l)
//!   wdns pir [--binpb] <out-dir> <list>...
//!                                the iOS URL filter database from lists
//!                                named <id>.txt: input.txtpb (or input.binpb
//!                                with --binpb) for PIRProcessDatabase,
//!                                superset.txt, lists/<id>.txt, manifest.json
//!   wdns multi <out.bin> <list>...
//!                                the multi-list index (up to 64 lists, one
//!                                bit each), list ids from file names
//!   wdns url-compile <out.txt> [--exceptions <file>] [--crawl <obs.tsv>]
//!                    [--report <report.json>] <list>...
//!                                compile exact host/path keys (Stage 1 + Stage 2)

use std::time::{Instant, SystemTime, UNIX_EPOCH};
use wdns_core::grammar::{parse_list_into, Report};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("report") => report(&args[1..]),
        Some("build") => build(&args[1..]),
        Some("bench") => bench(&args[1..]),
        Some("pir") => pir(&args[1..]),
        Some("bloom") => bloom(&args[1..]),
        Some("multi") => multi(&args[1..]),
        Some("url-compile") => url_compile(&args[1..]),
        _ => Err("usage: wdns report <list>... | build <request.json> | bench <snapshot> <names> [rounds] | pir [--binpb] <out-dir> <list>... | bloom <superset> <list>... | multi <out.bin> <list>... | url-compile <out.txt> [options] <list>...".into()),
    };
    if let Err(e) = result {
        eprintln!("{e}");
        std::process::exit(1);
    }
}

fn report(paths: &[String]) -> Result<(), String> {
    let mut total = Report::default();
    for path in paths {
        let text = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
        let report = parse_list_into(&String::from_utf8_lossy(&text), |_| {});
        println!("{path}\n{}", serde_json::to_string_pretty(&report).unwrap());
        total.merge(&report);
    }
    Ok(())
}

fn build(args: &[String]) -> Result<(), String> {
    let path = args.first().ok_or("build needs a request file")?;
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let request = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let report = wdns_core::build::build(&request)?;
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
    Ok(())
}

fn bloom(args: &[String]) -> Result<(), String> {
    let read = |p: &String| std::fs::read_to_string(p).map_err(|e| format!("{p}: {e}"));
    let superset_text = read(args.first().ok_or("bloom needs a superset file")?)?;
    let list_texts = args[1..].iter().map(read).collect::<Result<Vec<_>, _>>()?;
    let started = Instant::now();
    let superset: Vec<&str> = superset_text.lines().filter(|l| !l.is_empty()).collect();
    let selected: Vec<&str> = list_texts.iter().flat_map(|t| t.lines().filter(|l| !l.is_empty())).collect();
    let v = wdns_core::verify::verify(&wdns_core::verify::VerifyInput {
        selected: &selected,
        allow: &[],
        superset: &superset,
        tolerance: 1e-8,
        max_tries: 32,
        base_seed: 42,
    })
    .map_err(|e| format!("{e:?}"))?;
    println!(
        "{} keys, {} bits, {} tries, {} excluded checked, {:.2} s",
        v.filter.item_count,
        v.filter.bit_count,
        v.tries,
        v.excluded_checked,
        started.elapsed().as_secs_f64()
    );
    Ok(())
}


const VERIFIED_BLOOM_PRESETS: &[&[&str]] = &[
    &["url-paths"],
    &["hagezi-light"],
    &["hagezi-light", "url-paths"],
    &["hagezi-light", "hagezi-tif"],
    &["hagezi-light", "hagezi-tif", "url-paths"],
    &["hagezi-normal"],
    &["hagezi-normal", "url-paths"],
    &["hagezi-normal", "hagezi-tif"],
    &["hagezi-normal", "hagezi-tif", "url-paths"],
    &["hagezi-pro"],
    &["hagezi-pro", "url-paths"],
    &["hagezi-pro", "hagezi-tif"],
    &["hagezi-pro", "hagezi-tif", "url-paths"],
    &["hagezi-pro-plus"],
    &["hagezi-pro-plus", "url-paths"],
    &["hagezi-pro-plus", "hagezi-tif"],
    &["hagezi-pro-plus", "hagezi-tif", "url-paths"],
    &["hagezi-ultimate"],
    &["hagezi-ultimate", "url-paths"],
    &["hagezi-ultimate", "hagezi-tif"],
    &["hagezi-ultimate", "hagezi-tif", "url-paths"],
];

fn pir(args: &[String]) -> Result<(), String> {
    use std::fs::File;
    use std::io::{BufWriter, Write};
    use std::path::Path;
    let mut binpb = false;
    let mut positional: Vec<&str> = Vec::with_capacity(args.len());
    for arg in args {
        if arg == "--binpb" {
            binpb = true;
        } else {
            positional.push(arg);
        }
    }
    let out = Path::new(positional.first().ok_or("pir needs an output directory")?);
    let mut lists = Vec::with_capacity(positional.len().saturating_sub(1));
    for path in &positional[1..] {
        let id = Path::new(path).file_stem().and_then(|s| s.to_str()).ok_or(format!("{path}: no list id"))?;
        let raw = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
        lists.push(wdns_core::pir::keys_for(id, &String::from_utf8_lossy(&raw)));
    }
    let db = wdns_core::pir::from_list_keys(lists);
    std::fs::create_dir_all(out.join("lists")).map_err(|e| e.to_string())?;
    let create = |name: &str| -> Result<BufWriter<File>, String> {
        File::create(out.join(name)).map(BufWriter::new).map_err(|e| format!("{name}: {e}"))
    };
    let at = |name: &str, e: std::io::Error| format!("{name}: {e}");
    let input_name = if binpb { "input.binpb" } else { "input.txtpb" };
    {
        let mut w = create(input_name)?;
        let res = if binpb {
            wdns_core::pir::write_input_binpb(&db.superset, &mut w)
        } else {
            wdns_core::pir::write_input_txtpb(&db.superset, &mut w)
        };
        res.and_then(|()| w.flush()).map_err(|e| at(input_name, e))?;
    }
    // Lines joined by "\n" plus a final "\n": the bytes `join("\n") + "\n"` wrote.
    let write_lines = |name: &str, lines: &[String]| -> Result<(), String> {
        let mut w = create(name)?;
        for (i, line) in lines.iter().enumerate() {
            if i > 0 {
                w.write_all(b"\n").map_err(|e| at(name, e))?;
            }
            w.write_all(line.as_bytes()).map_err(|e| at(name, e))?;
        }
        w.write_all(b"\n").map_err(|e| at(name, e))?;
        w.flush().map_err(|e| at(name, e))
    };
    write_lines("superset.txt", &db.superset)?;
    for list in &db.lists {
        let lines = if list.keys.is_empty() && !list.allow.is_empty() { &list.allow } else { &list.keys };
        write_lines(&format!("lists/{}.txt", list.id), lines)?;
    }
    let sup: Vec<&str> = db.superset.iter().map(String::as_str).collect();
    let mut verified_blooms = serde_json::Map::new();
    for preset in VERIFIED_BLOOM_PRESETS {
        let mut sel: Vec<&str> = Vec::new();
        let mut complete = true;
        for &id in *preset {
            match db.lists.iter().find(|l| l.id == id && !l.keys.is_empty()) {
                Some(l) => sel.extend(l.keys.iter().map(String::as_str)),
                None => {
                    complete = false;
                    break;
                }
            }
        }
        if !complete || sel.is_empty() {
            continue;
        }
        match wdns_core::verify::verify(&wdns_core::verify::VerifyInput {
            selected: &sel,
            allow: &[],
            superset: &sup,
            tolerance: 1e-8,
            max_tries: 32,
            base_seed: 0x7764_6e73,
        }) {
            Ok(v) => {
                let mut key_ids: Vec<&str> = preset.to_vec();
                key_ids.sort_unstable();
                verified_blooms.insert(
                    key_ids.join(","),
                    serde_json::json!({
                        "bit_count": v.filter.bit_count,
                        "hash_count": v.filter.hash_count,
                        "seed": v.seed,
                        "tolerance": 1e-8,
                    }),
                );
            }
            Err(e) => {
                eprintln!("warning: verified_bloom preset {:?} failed: {e:?}", preset);
            }
        }
    }
    let url_paths_bloom = verified_blooms.get("url-paths").cloned();
    let mut manifest = serde_json::json!({
        "superset": db.superset.len(),
        "lists": db.lists.iter().map(|l| {
            if l.keys.is_empty() && !l.allow.is_empty() {
                serde_json::json!({
                    "id": l.id, "keys": l.allow.len(), "allowlist": true, "has_paths": l.has_paths, "subdomain_only": l.subdomain_only, "allow_conflicts": l.allow_conflicts,
                })
            } else {
                serde_json::json!({
                    "id": l.id, "keys": l.keys.len(), "has_paths": l.has_paths, "subdomain_only": l.subdomain_only, "allow_conflicts": l.allow_conflicts,
                })
            }
        }).collect::<Vec<_>>(),
    });
    if let Some(b) = url_paths_bloom {
        manifest["url_paths_bloom"] = b;
    }
    if !verified_blooms.is_empty() {
        manifest["verified_blooms"] = serde_json::Value::Object(verified_blooms);
    }
    std::fs::write(out.join("manifest.json"), serde_json::to_string_pretty(&manifest).unwrap())
        .map_err(|e| format!("manifest.json: {e}"))?;
    println!("{}", serde_json::to_string_pretty(&manifest).unwrap());
    Ok(())
}

fn multi(args: &[String]) -> Result<(), String> {
    use std::path::Path;
    use wdns_core::multi::{write_atomically, MultiIndexBuilder};
    let out = Path::new(args.first().ok_or("multi needs an output file")?);
    if args.len() < 2 {
        return Err("multi needs at least one list file".into());
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|e| e.to_string())?.as_secs();
    let started = Instant::now();
    let mut builder = MultiIndexBuilder::new();
    for path in &args[1..] {
        let id = Path::new(path).file_stem().and_then(|s| s.to_str()).ok_or(format!("{path}: no list id"))?;
        let raw = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
        builder.add_list(id, &String::from_utf8_lossy(&raw))?;
    }
    let index = builder.finish(now, now)?;
    let report = index.report(started.elapsed().as_millis());
    write_atomically(out, index.as_bytes()).map_err(|e| format!("{}: {e}", out.display()))?;
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
    Ok(())
}

fn url_compile(args: &[String]) -> Result<(), String> {
    use std::fs::File;
    use std::io::{BufReader, BufWriter, Write};
    use wdns_core::url_compile::UrlCompiler;

    let out_path = args.first().ok_or("url-compile needs an output path")?;
    let mut exceptions: Vec<String> = Vec::new();
    let mut crawls: Vec<String> = Vec::new();
    let mut report_path: Option<String> = None;
    let mut lists: Vec<String> = Vec::new();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--exceptions" => {
                i += 1;
                exceptions.push(args.get(i).ok_or("--exceptions needs a file")?.clone());
            }
            "--crawl" => {
                i += 1;
                crawls.push(args.get(i).ok_or("--crawl needs a TSV file")?.clone());
            }
            "--report" => {
                i += 1;
                report_path = Some(args.get(i).ok_or("--report needs a file")?.clone());
            }
            flag if flag.starts_with('-') => return Err(format!("unknown flag: {flag}")),
            path => lists.push(path.to_string()),
        }
        i += 1;
    }

    let mut compiler = UrlCompiler::new();
    for path in &lists {
        let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
        compiler.add_filter_list(&String::from_utf8_lossy(&bytes));
    }
    for path in &exceptions {
        let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
        compiler.add_exceptions(&String::from_utf8_lossy(&bytes));
    }
    for path in &crawls {
        let file = File::open(path).map_err(|e| format!("{path}: {e}"))?;
        compiler
            .observe_tsv(BufReader::new(file))
            .map_err(|e| format!("{path}: {e}"))?;
    }

    let compiled = compiler.finish();
    let mut w = BufWriter::new(File::create(out_path).map_err(|e| format!("{out_path}: {e}"))?);
    for key in &compiled.keys {
        w.write_all(key.as_bytes()).map_err(|e| e.to_string())?;
        w.write_all(b"\n").map_err(|e| e.to_string())?;
    }
    w.flush().map_err(|e| e.to_string())?;
    let report_json = serde_json::to_string_pretty(&compiled.report).unwrap();
    if let Some(rp) = report_path {
        std::fs::write(&rp, &report_json).map_err(|e| format!("{rp}: {e}"))?;
    }
    println!("{report_json}");
    Ok(())
}

/// Resident set size of this process, from the kernel.
fn resident_bytes() -> u64 {
    let out = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .ok();
    out.and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map_or(0, |kb| kb * 1024)
}

fn bench(args: &[String]) -> Result<(), String> {
    let snapshot_path = args.first().ok_or("bench needs a snapshot")?;
    let names_path = args.get(1).ok_or("bench needs a names file")?;
    let rounds: usize = args.get(2).and_then(|r| r.parse().ok()).unwrap_or(3);
    let names: Vec<String> = std::fs::read_to_string(names_path)
        .map_err(|e| e.to_string())?
        .lines()
        .map(String::from)
        .collect();
    let before = resident_bytes();
    let opened = Instant::now();
    let snap = wdns_core::snapshot::Snapshot::open(std::path::Path::new(snapshot_path)).map_err(|e| e.to_string())?;
    let open_ms = opened.elapsed().as_secs_f64() * 1e3;
    let after_open = resident_bytes();
    let mut blocked = 0usize;
    let mut best = f64::MAX;
    for _ in 0..rounds {
        blocked = 0;
        let started = Instant::now();
        for name in &names {
            blocked += snap.lookup(name, "", true, false).is_block() as usize;
        }
        best = best.min(started.elapsed().as_secs_f64());
    }
    let after_lookups = resident_bytes();
    let mb = |b: u64| b as f64 / 1_048_576.0;
    println!(
        "{}",
        serde_json::json!({
            "snapshot_entries": snap.block_count(),
            "snapshot_bytes": std::fs::metadata(snapshot_path).map(|m| m.len()).unwrap_or(0),
            "open_ms": open_ms,
            "lookups": names.len(),
            "blocked": blocked,
            "ns_per_lookup": best * 1e9 / names.len() as f64,
            "rss_mb_before_open": mb(before),
            "rss_mb_after_open": mb(after_open),
            "rss_mb_after_lookups": mb(after_lookups),
        })
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::VERIFIED_BLOOM_PRESETS;

    #[test]
    fn verified_bloom_presets_include_recommended_baselines() {
        let mut keys: Vec<String> = VERIFIED_BLOOM_PRESETS
            .iter()
            .map(|preset| {
                let mut ids = preset.to_vec();
                ids.sort_unstable();
                ids.join(",")
            })
            .collect();
        keys.sort();
        keys.dedup();
        assert_eq!(keys.len(), VERIFIED_BLOOM_PRESETS.len());
        for expected in [
            "url-paths",
            "hagezi-pro",
            "hagezi-pro,url-paths",
            "hagezi-pro,hagezi-tif",
            "hagezi-pro,hagezi-tif,url-paths",
        ] {
            assert!(keys.iter().any(|k| k == expected), "missing preset {expected}");
        }
    }
}
