//! The zip record layout against Go 1.27 `archive/zip` where Zip64 starts (65,535 or more
//! entries, sizes and offsets at or past 4 GiB - 1), from `tests/fixtures/go_zip64.tsv`
//! (`generator/zip64_main.go.txt`): Go writes each archive with a stand-in compressor and
//! hashes its "skeleton", every byte except each compressed-data run, which is replaced by
//! its length. The same skeleton is built here from the port's record writers, without
//! materializing gigabytes of data. Before decision D15 such workbooks were refused.

use output_xlsx_rs::zip::{self, Record};

mod common;

struct Entry {
    name: String,
    crc: u32,
    uncompressed: u64,
    compressed: u64,
}

/// (FNV-1a 64 of the skeleton, archive length).
fn skeleton(entries: &[Entry]) -> (String, u64) {
    let mut sk = Vec::new();
    let mut written = 0u64;
    let mut records = Vec::new();
    for e in entries {
        let offset = written;
        let lh = zip::local_header(&e.name).expect("local header");
        sk.extend_from_slice(&lh);
        written += lh.len() as u64;
        if e.compressed > 0 {
            sk.extend_from_slice(&e.compressed.to_le_bytes());
            written += e.compressed;
        }
        let r = Record {
            name: e.name.clone(),
            crc: e.crc,
            compressed: e.compressed,
            uncompressed: e.uncompressed,
            offset,
        };
        let dd = zip::data_descriptor(&r);
        sk.extend_from_slice(&dd);
        written += dd.len() as u64;
        records.push(r);
    }
    let cd = zip::central_directory(&records, written).expect("central directory");
    sk.extend_from_slice(&cd);
    written += cd.len() as u64;
    let h = common::fnv(&sk);
    let hash = h.split('-').next().unwrap_or("").to_string();
    (hash, written)
}

#[test]
fn zip64_layout_matches_go() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/go_zip64.tsv");
    let text = std::fs::read_to_string(path).expect("go_zip64.tsv");
    let mut cases = 0;
    for line in text.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        let case = f[0];
        let entries: Vec<Entry> = if let Some(n) = case.strip_prefix("records-") {
            let n: usize = n.parse().expect("count");
            (0..n)
                .map(|i| Entry {
                    name: format!("f/{i:05}"),
                    crc: zip::crc32(b"x"),
                    uncompressed: 1,
                    compressed: 1,
                })
                .collect()
        } else {
            f[1..f.len() - 1]
                .iter()
                .map(|e| {
                    let p: Vec<&str> = e.split(':').collect();
                    Entry {
                        name: p[0].to_string(),
                        crc: p[1].parse().expect("crc"),
                        uncompressed: p[2].parse().expect("size"),
                        compressed: p[3].parse().expect("csize"),
                    }
                })
                .collect()
        };
        let (hash, len) = skeleton(&entries);
        assert_eq!(
            format!("{hash}-{len}"),
            *f.last().expect("digest"),
            "{case}"
        );
        cases += 1;
    }
    assert_eq!(cases, 7);
}

/// The whole writer on a workbook-sized archive past 65,535 entries: readable, with the
/// Zip64 end records and the classic record saying 0xFFFF.
#[test]
fn many_entries_get_zip64_end_records() {
    let files: Vec<(String, Vec<u8>)> = (0..65_536)
        .map(|i| (format!("f/{i:05}"), b"x".to_vec()))
        .collect();
    let out = zip::write(&files).expect("zip");
    let eocd = out.len() - 22;
    assert_eq!(&out[eocd..eocd + 4], b"PK\x05\x06");
    assert_eq!(&out[eocd + 8..eocd + 12], &[0xFF, 0xFF, 0xFF, 0xFF]);
    let loc = eocd - 20;
    assert_eq!(&out[loc..loc + 4], b"PK\x06\x07");
    let rec = loc - 56;
    assert_eq!(&out[rec..rec + 4], b"PK\x06\x06");
    assert_eq!(
        u64::from_le_bytes(out[rec + 24..rec + 32].try_into().expect("8")),
        65_536
    );
}
