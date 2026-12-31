//! Each model header maps the labels of `constants.rs` to terms of the model,
//! and each Tamarin header also maps the fields of the messages it reads.
//! These tests hold each line to the code and to the model:
//!
//! - Each model maps a label or the fields of a message.
//! - Each label of `constants.rs` is mapped by a model or named in
//!   `LEFT_OUT`, and each message of `MESSAGES` is mapped by a model.
//! - Each mapped label and field exists in the code, and the model uses the
//!   term that stands for it.
//!
//! A label or a field that the code adds, renames, or drops therefore fails
//! here until a header maps it.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

/// The heading of the block that maps labels.
const LABELS_HEADING: &str = "Labels of constants.rs:";

/// The start of the heading of a block that maps the fields of a message.
const FIELDS_HEADING: &str = "Fields of ";

/// The labels that no model maps.
const LEFT_OUT: [&str; 4] = [
	// The models derive the key of one direction, and the other derives the
	// same way under its own label.
	"TIGHTBEAM_S2C_KDF_INFO",
	// A seal binds its session through its key and its content, and the key
	// identifier names that key.
	"TIGHTBEAM_ACK_KEY_ID_DOMAIN",
	"TIGHTBEAM_CLOSING_KEY_ID_DOMAIN",
	// Records sit outside every model.
	"TIGHTBEAM_RECORD_KEY_ID_DOMAIN",
];

/// The messages that the models map, each a struct beside its path under
/// `src/`.
const MESSAGES: [(&str, &str); 17] = [
	("ClientHello", "transport/handshake/mod.rs"),
	("ServerHandshake", "transport/handshake/mod.rs"),
	("SessionReceipt", "transport/handshake/receipt.rs"),
	("OpeningContent", "transport/handshake/flow/cms.rs"),
	("MuxRekeyRequestPackage", "transport/envelopes.rs"),
	("MuxRekeyResponsePackage", "transport/envelopes.rs"),
	("MuxRekeyAckPackage", "transport/envelopes.rs"),
	("Frame", "frame/mod.rs"),
	("Metadata", "frame/mod.rs"),
	("RegisterHiveRequest", "colony/protocol.rs"),
	("ServletAddressUpdate", "colony/protocol.rs"),
	("PeerAdvertisement", "colony/protocol.rs"),
	("GossipPublish", "colony/protocol.rs"),
	("GossipRumor", "colony/protocol.rs"),
	("GossipRelay", "colony/protocol.rs"),
	("SecurityScope", "bundle/security/context.rs"),
	("Protection", "bundle/security/context.rs"),
];

/// The text of the file at `path` under the crate folder.
fn read(path: &str) -> String {
	let full = Path::new(env!("CARGO_MANIFEST_DIR")).join(path);
	fs::read_to_string(&full).unwrap_or_else(|error| panic!("{} fails to read: {error}", full.display()))
}

/// Whether `text` holds `term` as a whole term: no letter, digit, or
/// underscore touches it on either side.
fn uses(text: &str, term: &str) -> bool {
	let is_word = |c: char| c.is_alphanumeric() || c == '_';

	text.match_indices(term).any(|(start, _)| {
		let before = text[..start].chars().next_back();
		let after = text[start + term.len()..].chars().next();
		!before.is_some_and(is_word) && !after.is_some_and(is_word)
	})
}

/// What a block of a model header maps.
#[derive(Debug, Eq, PartialEq)]
enum Heading {
	/// The labels of `constants.rs`.
	Labels,
	/// The fields of the struct `name` in the source at `path` under `src/`.
	Fields { name: String, path: String },
}

impl Heading {
	/// The heading that `text` states, or `None` when `text` starts no block.
	/// A line that starts a block and fails to parse fails the test, so a
	/// wrapped or mistyped heading never drops its block.
	fn parse(text: &str) -> Option<Heading> {
		if text == LABELS_HEADING {
			return Some(Heading::Labels);
		}

		let starts_a_block = text.starts_with("Labels of ") || text.starts_with(FIELDS_HEADING);
		if !starts_a_block {
			return None;
		}

		let target = text.strip_prefix(FIELDS_HEADING).and_then(|rest| rest.strip_suffix(':'));
		let parts = target.and_then(|target| target.split_once(" in "));
		let (name, path) = parts.unwrap_or_else(|| panic!("a heading fails to parse: {text}"));

		Some(Heading::Fields { name: name.to_owned(), path: path.to_owned() })
	}
}

/// One block of a model header: a heading and its rows, each the name of the
/// code beside the term of the model that stands for it.
struct Block {
	heading: Heading,
	rows: Vec<(String, String)>,
}

/// A model of this folder, split at the end of its header comment.
struct Model {
	file: String,
	header: String,
	body: String,
}

impl Model {
	/// Every model of this folder, the Tamarin models and the ProVerif models,
	/// in file name order.
	fn all() -> Vec<Model> {
		let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/tamarin");
		let entries = fs::read_dir(&folder).expect("the model folder lists its files");
		let names = entries.map(|entry| entry.expect("each entry of the model folder reads").file_name());
		let files = names.filter_map(|name| name.into_string().ok());
		let is_model = |name: &String| name.ends_with(".spthy") || name.ends_with(".pv");

		let mut models: Vec<String> = files.filter(is_model).collect();
		models.sort();
		models.into_iter().map(Model::load).collect()
	}

	/// The model in `file`. A Tamarin header ends at `*/`, and a ProVerif
	/// header ends at `*)`.
	fn load(file: String) -> Model {
		let text = read(&format!("tests/tamarin/{file}"));
		let proverif = file.ends_with(".pv");
		let end = if proverif {
			"*)"
		} else {
			"*/"
		};

		let (header, body) = text.split_once(end).expect("each model opens with a header comment");
		Model { header: header.to_owned(), body: body.to_owned(), file }
	}

	/// The blocks of the header. Each row follows its heading, indented three
	/// spaces past the comment star, and a blank line after the rows ends the
	/// block.
	fn blocks(&self) -> Vec<Block> {
		let mut blocks: Vec<Block> = Vec::new();
		let mut open = false;

		for line in self.header.lines() {
			let text = line.trim_start().trim_start_matches('*');

			if let Some(heading) = Heading::parse(text.trim()) {
				blocks.push(Block { heading, rows: Vec::new() });
				open = true;
				continue;
			}

			let blank = text.trim().is_empty();
			let row = text.strip_prefix("   ").filter(|_| !blank);
			match (open, row, blocks.last_mut()) {
				(true, Some(row), Some(block)) => block.rows.push(Model::row(row)),
				(true, None, Some(block)) if !block.rows.is_empty() => open = false,
				_ => {}
			}
		}

		blocks
	}

	/// The name of the code and the term of the model that a row holds. A row
	/// of another shape fails the test.
	fn row(text: &str) -> (String, String) {
		let words: Vec<&str> = text.split_whitespace().collect();
		let [code, term] = words.as_slice() else {
			panic!("a row holds a name and a term: {text}");
		};

		(code.to_string(), term.to_string())
	}

	/// The rows of the label block, each a constant beside its term.
	fn labels(&self) -> Vec<(String, String)> {
		let blocks = self.blocks().into_iter();
		let labels = blocks.filter(|block| block.heading == Heading::Labels);
		labels.flat_map(|block| block.rows).collect()
	}
}

/// The names of the `tb/` label constants of `constants.rs`.
fn code_labels() -> BTreeSet<String> {
	let constants = read("src/constants.rs");
	let declared = constants.lines().filter_map(|line| line.strip_prefix("pub const "));
	let labels = declared.filter(|line| line.contains(": &[u8] = b\"tb/"));
	let names: BTreeSet<String> = labels.filter_map(|line| line.split(':').next()).map(str::to_owned).collect();

	let (production, _) = constants.split_once("#[cfg(test)]").expect("constants.rs holds its tests");
	let literals = production.matches("b\"tb/").count();
	let one_line_each = names.len() == literals;
	assert!(one_line_each, "each tb/ literal is a label constant on one line");

	names
}

/// The field names of `name` in the source at `path` under `src/`.
fn struct_fields(path: &str, name: &str) -> BTreeSet<String> {
	let source = read(&format!("src/{path}"));
	let openings = [format!(" struct {name} {{"), format!(" struct {name}<'a> {{")];
	let opens = |line: &str| openings.iter().any(|opening| line.ends_with(opening));

	let after = source.lines().skip_while(|line| !opens(line)).skip(1);
	let body = after.take_while(|line| line.trim() != "}");
	let fields = body.map(str::trim).filter(|line| declares_a_field(line));

	let names = fields.filter_map(|line| line.split(':').next());
	let bare = names.map(|name| name.rsplit(' ').next().unwrap_or(name));
	bare.map(str::to_owned).collect()
}

/// Whether a trimmed line of a struct body declares a field: it holds text,
/// and it is no comment and no attribute.
fn declares_a_field(line: &str) -> bool {
	let annotation = line.starts_with("//") || line.starts_with("#[");
	!line.is_empty() && !annotation
}

/// Each model maps a label or the fields of a message.
#[test]
fn each_model_maps_its_code() {
	for model in Model::all() {
		let blocks = model.blocks();
		let maps_a_message = blocks.iter().any(|block| matches!(block.heading, Heading::Fields { .. }));
		let maps_a_label = !model.labels().is_empty();
		assert!(maps_a_label || maps_a_message, "{} maps no label and no message", model.file);
	}
}

/// Each label a model maps is a `tb/` label of `constants.rs`, the model uses
/// its term, and no constant or term repeats in one model.
#[test]
fn each_mapped_label_is_a_label_of_the_code() {
	let labels = code_labels();

	for model in Model::all() {
		let file = &model.file;
		let mapped = model.labels();

		let constants: BTreeSet<&String> = mapped.iter().map(|(constant, _)| constant).collect();
		let terms: BTreeSet<&String> = mapped.iter().map(|(_, term)| term).collect();
		assert_eq!(constants.len(), mapped.len(), "{file} maps a constant twice");
		assert_eq!(terms.len(), mapped.len(), "{file} maps a term twice");

		for (constant, term) in &mapped {
			let used = uses(&model.body, term);
			assert!(labels.contains(constant), "{file} maps {constant}, which is no label");
			assert!(used, "{file} maps {constant} to {term}, which it never uses");
		}
	}
}

/// Each model maps every label term that it uses, where a label term is one
/// that some model maps.
#[test]
fn each_model_maps_each_label_term_it_uses() {
	let models = Model::all();
	let rows = models.iter().flat_map(|model| model.labels());
	let terms: BTreeSet<String> = rows.map(|(_, term)| term).collect();

	for model in &models {
		let mapped = model.labels();
		let own: BTreeSet<&String> = mapped.iter().map(|(_, term)| term).collect();
		let used = terms.iter().filter(|term| uses(&model.body, term));

		for term in used {
			assert!(own.contains(term), "{} uses {term} and maps no label to it", model.file);
		}
	}
}

/// Each `tb/` label of `constants.rs` is mapped by a model or left out, and
/// never both.
#[test]
fn each_label_is_mapped_or_left_out() {
	let rows = Model::all().into_iter().flat_map(|model| model.labels());
	let mapped: BTreeSet<String> = rows.map(|(constant, _)| constant).collect();
	let left_out: BTreeSet<String> = LEFT_OUT.into_iter().map(str::to_owned).collect();

	let both: Vec<_> = mapped.intersection(&left_out).collect();
	assert!(both.is_empty(), "mapped and left out: {both:?}");

	let covered: BTreeSet<String> = mapped.union(&left_out).cloned().collect();
	assert_eq!(covered, code_labels());
}

/// The field blocks of the models name each message of `MESSAGES` once, each
/// block names every field of its message, and the model uses the term of
/// each.
#[test]
fn each_message_maps_every_field() {
	let mut named: Vec<(String, String)> = Vec::new();

	for model in Model::all() {
		let file = &model.file;

		for block in model.blocks() {
			let Heading::Fields { name, path } = block.heading else {
				continue;
			};

			let fields = struct_fields(&path, &name);
			let listed: BTreeSet<String> = block.rows.iter().map(|(field, _)| field.clone()).collect();
			assert_eq!(listed, fields, "{file} lists the fields of {name}");

			for (field, term) in &block.rows {
				let used = uses(&model.body, term);
				assert!(used, "{file} maps {name}.{field} to {term}, which it never uses");
			}

			named.push((name, path));
		}
	}

	let messages = MESSAGES.into_iter().map(|(name, path)| (name.to_owned(), path.to_owned()));
	let mut expected: Vec<(String, String)> = messages.collect();
	expected.sort();
	named.sort();
	assert_eq!(named, expected);
}
