use csv_core::{ReadRecordResult, Reader};
use serde::Serialize;
use std::{fs::File, io::Read, path::Path};
use vigipastore_core::Record;
use zeroize::Zeroizing;

pub(crate) const MAX_BYTES: usize = 8 * 1024 * 1024;
pub(crate) const MAX_ROWS: usize = 2000;
const HEADERS: [&str; 5] = ["title", "username", "password", "website", "notes"];

pub(crate) struct Draft {
    pub id: u64,
    pub epoch: u64,
    pub rows: Vec<(usize, Record)>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PreviewRow {
    pub row: usize,
    #[serde(flatten)]
    pub status: PreviewStatus,
}

#[derive(Serialize)]
#[serde(untagged)]
pub(crate) enum PreviewStatus {
    Ready {
        title: String,
        username: String,
        #[serde(rename = "hasPassword")]
        has_password: bool,
    },
    Invalid {
        error: &'static str,
    },
}

pub(crate) struct Parsed {
    pub records: Vec<(usize, Record)>,
    pub preview: Vec<PreviewRow>,
}

pub(crate) fn open(path: &Path, mut check: impl FnMut() -> bool) -> Result<Parsed, &'static str> {
    if !path.metadata().is_ok_and(|metadata| metadata.is_file()) {
        return Err("CsvUnreadable");
    }
    let file = File::open(path).map_err(|_| "CsvUnreadable")?;
    let metadata = file.metadata().map_err(|_| "CsvUnreadable")?;
    if !metadata.is_file() {
        return Err("CsvUnreadable");
    }
    if metadata.len() > MAX_BYTES as u64 {
        return Err("CsvLimit");
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_BYTES + 1));
    let mut input = file.take((MAX_BYTES + 1) as u64);
    let mut chunk = Zeroizing::new([0; 8192]);
    loop {
        if !check() {
            return Err("Locked");
        }
        let count = input.read(&mut chunk[..]).map_err(|_| "CsvUnreadable")?;
        if count == 0 {
            break;
        }
        bytes.extend_from_slice(&chunk[..count]);
    }
    parse(&bytes, check)
}

fn parse(bytes: &[u8], mut check: impl FnMut() -> bool) -> Result<Parsed, &'static str> {
    if bytes.len() > MAX_BYTES {
        return Err("CsvLimit");
    }
    let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    std::str::from_utf8(bytes).map_err(|_| "CsvEncoding")?;
    let ranges = record_ranges(bytes, &mut check)?;
    let (header, rows) = ranges.split_first().ok_or("CsvHeaders")?;
    let mut reader = Reader::new();
    let mut output = Zeroizing::new(vec![0; bytes.len() + 1]);
    let header = decode(&mut reader, header.1, &mut output).map_err(|_| "CsvHeaders")?;
    let mut order = [0; HEADERS.len()];
    for (index, name) in HEADERS.iter().enumerate() {
        order[index] = header
            .iter()
            .position(|field| field == name)
            .ok_or("CsvHeaders")?;
    }

    let mut parsed = Parsed {
        records: Vec::with_capacity(rows.len()),
        preview: Vec::with_capacity(rows.len()),
    };
    for &(row, content) in rows {
        if !check() {
            return Err("Locked");
        }
        let status = match decode(&mut reader, content, &mut output)
            .and_then(|columns| to_record(columns, order))
        {
            Ok(record) => {
                let status = PreviewStatus::Ready {
                    title: preview_text(&record.title),
                    username: preview_text(&record.login),
                    has_password: !record.password.is_empty(),
                };
                parsed.records.push((row, record));
                status
            }
            Err(error) => PreviewStatus::Invalid { error },
        };
        parsed.preview.push(PreviewRow { row, status });
    }
    Ok(parsed)
}

fn decode<'a>(
    reader: &mut Reader,
    row: &[u8],
    output: &'a mut [u8],
) -> Result<[&'a str; 5], &'static str> {
    reader.reset();
    let mut ends = [0; 6];
    // The file-level BOM was handled once in parse. Preserve a BOM in a cell.
    if row.starts_with(b"\xef\xbb\xbf") {
        reader.read_record(b"\n", output, &mut ends);
    }
    let (mut state, _, mut copied, mut fields) = reader.read_record(row, output, &mut ends);
    if state == ReadRecordResult::InputEmpty {
        let (next, _, written, endings) =
            reader.read_record(&[], &mut output[copied..], &mut ends[fields..]);
        state = next;
        copied += written;
        fields += endings;
    }
    if state != ReadRecordResult::Record || fields != HEADERS.len() || ends[fields - 1] != copied {
        return Err("ColumnCount");
    }
    let mut columns = [""; 5];
    let mut start = 0;
    for (column, end) in columns.iter_mut().zip(ends) {
        *column = std::str::from_utf8(&output[start..end]).map_err(|_| "InvalidText")?;
        start = end;
    }
    Ok(columns)
}

fn to_record(columns: [&str; 5], order: [usize; 5]) -> Result<Record, &'static str> {
    let [title, username, password, website, notes] = order.map(|index| columns[index]);
    if title.trim().is_empty() {
        return Err("TitleRequired");
    }
    let record = Record {
        title: title.to_owned(),
        login: username.to_owned(),
        password: password.to_owned(),
        website: website.to_owned(),
        notes: notes.to_owned(),
        tags: Vec::new(),
        created_at: 0,
        modified_at: 0,
        password_date: None,
    };
    record.canonical_bytes().map_err(|_| "RecordTooLarge")?;
    Ok(record)
}

pub(crate) fn preview_text(text: &str) -> String {
    let mut chars = text.chars();
    let mut output: String = chars.by_ref().take(160).collect();
    if chars.next().is_some() {
        output.push('…');
    }
    output
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Field {
    Start,
    Plain,
    Quoted,
    Closed,
}

// csv-core accepts ambiguous quoting. Validate boundaries first so malformed
// input cannot silently turn two physical records into one.
fn record_ranges<'a>(
    bytes: &'a [u8],
    check: &mut impl FnMut() -> bool,
) -> Result<Vec<(usize, &'a [u8])>, &'static str> {
    let mut rows = Vec::new();
    let (mut start, mut line, mut row_line) = (0, 1, 1);
    let mut field = Field::Start;
    for (index, &byte) in bytes.iter().enumerate() {
        if index % 8192 == 0 && !check() {
            return Err("Locked");
        }
        if byte == b'\n' {
            if field != Field::Quoted {
                let end = if index > start && bytes[index - 1] == b'\r' {
                    index - 1
                } else {
                    index
                };
                push_range(&mut rows, row_line, &bytes[start..end])?;
                field = Field::Start;
                start = index + 1;
                row_line = line + 1;
            }
            line += 1;
            continue;
        }
        if byte == b'\r' && field != Field::Quoted {
            if bytes.get(index + 1) != Some(&b'\n') {
                return Err("CsvMalformed");
            }
            continue;
        }
        field = match (field, byte) {
            (Field::Start | Field::Closed, b'"') => Field::Quoted,
            (Field::Quoted, b'"') => Field::Closed,
            (Field::Quoted, _) => Field::Quoted,
            (_, b',') => Field::Start,
            (Field::Plain, b'"') | (Field::Closed, _) => return Err("CsvMalformed"),
            _ => Field::Plain,
        };
    }
    if field == Field::Quoted {
        return Err("CsvMalformed");
    }
    push_range(&mut rows, row_line, &bytes[start..])?;
    Ok(rows)
}

fn push_range<'a>(
    rows: &mut Vec<(usize, &'a [u8])>,
    line: usize,
    row: &'a [u8],
) -> Result<(), &'static str> {
    if !row.is_empty() {
        if rows.len() > MAX_ROWS {
            return Err("CsvLimit");
        }
        rows.push((line, row));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supports_bom_reordered_fields_quotes_and_multiline_notes() {
        let bytes = "\u{feff}password,username,title,notes,website\r\n\"Pass,123\",alex,\"Café \"\"dev\"\"\",\"line one\r\nline two\",https://example.test\r\n,,,,\r\n,dev,Another,,";
        let parsed = parse(bytes.as_bytes(), || true).unwrap();
        assert_eq!(
            parsed.preview.iter().map(|row| row.row).collect::<Vec<_>>(),
            [2, 4, 5]
        );
        assert_eq!(parsed.records.len(), 2);
        let record = &parsed.records[0].1;
        assert_eq!(record.title, "Café \"dev\"");
        assert_eq!(record.login, "alex");
        assert_eq!(record.password, "Pass,123");
        assert_eq!(record.notes, "line one\r\nline two");
        assert_eq!(record.website, "https://example.test");
        let preview = serde_json::to_string(&parsed.preview).unwrap();
        assert!(preview.contains("TitleRequired"));
        assert!(!preview.contains("Pass,123"));
        assert!(!preview.contains("line one"));
    }

    #[test]
    fn malformed_headers_and_unclosed_quotes_fail_and_column_errors_stay_in_the_review() {
        for bytes in [
            b"title,username,password,website,title".as_slice(),
            b"title,username,password,website,notes,extra",
        ] {
            assert_eq!(parse(bytes, || true).err(), Some("CsvHeaders"));
        }
        assert_eq!(
            parse(b"title,username,password,website,notes\n\"unclosed", || {
                true
            })
            .err(),
            Some("CsvMalformed")
        );
        assert_eq!(
            parse(
                b"title,username,password,website,notes\n\"closed\"garbage,,,",
                || true
            )
            .err(),
            Some("CsvMalformed")
        );
        let parsed = parse(
            b"title,username,password,website,notes\nshort,x\nlong,a,b,c,d,e,f\nvalid,,,,",
            || true,
        )
        .unwrap();
        assert!(matches!(
            parsed.preview[0].status,
            PreviewStatus::Invalid {
                error: "ColumnCount"
            }
        ));
        assert!(matches!(
            parsed.preview[1].status,
            PreviewStatus::Invalid {
                error: "ColumnCount"
            }
        ));
        assert_eq!(parsed.records[0].0, 4);
    }

    #[test]
    fn enforces_file_and_row_limits_and_honours_lock() {
        assert_eq!(
            parse(&vec![b'a'; MAX_BYTES + 1], || true).err(),
            Some("CsvLimit")
        );
        let input = format!(
            "title,username,password,website,notes\n{}",
            "item,,,,\n".repeat(MAX_ROWS + 1)
        );
        assert_eq!(parse(input.as_bytes(), || true).err(), Some("CsvLimit"));
        assert_eq!(
            parse(b"title,username,password,website,notes\nitem,,,,", || false).err(),
            Some("Locked")
        );
    }

    #[test]
    fn retains_bom_characters_inside_data_rows() {
        let bytes = b"title,username,password,website,notes\n\xef\xbb\xbfExample,,,,";
        let parsed = parse(bytes, || true).unwrap();
        assert_eq!(parsed.records[0].1.title, "\u{feff}Example");
    }
}
