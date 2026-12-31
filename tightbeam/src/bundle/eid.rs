//! Endpoint IDs and node IDs.
//!
//! # Sources
//!
//! - RFC 9171 §4.2.5: <https://datatracker.ietf.org/doc/html/rfc9171#section-4.2.5>
//! - RFC 9758, the `ipn` scheme: <https://datatracker.ietf.org/doc/html/rfc9758>

#[cfg(not(feature = "std"))]
use alloc::string::String;

use core::fmt;
use core::num::NonZeroU64;
use core::str::FromStr;

use crate::bundle::cbor::{Reader, Writer};
use crate::bundle::BundleRefusal;
use crate::urn::Urn;

/// The scheme code of `dtn` (RFC 9171 §9.6).
const DTN: u64 = 1;

/// The scheme code of `ipn` (RFC 9171 §9.6).
const IPN: u64 = 2;

/// The node number of the LocalNode `ipn` endpoints (RFC 9758 §3.4.2).
const LOCAL_NODE: u64 = 0xffff_ffff;

/// An endpoint that a bundle names (RFC 9171 §4.2.5.1).
///
/// Both encodings of an `ipn` ID give one value (RFC 9758 §6.4). The null
/// endpoint is `dtn:none`, and `ipn` writes it as `ipn:0.0`. The names of a
/// `dtn` ID compare octet by octet.
///
/// # Examples
///
/// ```
/// use tightbeam::bundle::{BundleRefusal, EndpointId};
///
/// let relay: EndpointId = "ipn:977000.100.1".parse()?;
/// let station: EndpointId = "dtn://station/telemetry".parse()?;
///
/// assert_eq!(relay.to_string(), "ipn:977000.100.1");
/// assert_eq!(station.to_string(), "dtn://station/telemetry");
/// assert_eq!("ipn:0.0".parse::<EndpointId>()?, EndpointId::Null);
/// # Ok::<(), BundleRefusal>(())
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub enum EndpointId {
	/// The null endpoint, which has no members.
	#[default]
	Null,
	/// An endpoint of the `ipn` scheme (RFC 9758).
	Ipn {
		/// The fully qualified node number. Its upper 32 bits are the allocator
		/// identifier, and its lower 32 bits are the node number (RFC 9758
		/// §6.1.1).
		node: NonZeroU64,
		/// The service number. Zero names the administrative endpoint of the
		/// node.
		service: u64,
	},
	/// An endpoint of the `dtn` scheme.
	Dtn(DtnEndpoint),
}

impl EndpointId {
	/// The node that is the one member of this endpoint, or `None` for the null
	/// endpoint and for a group of nodes.
	#[must_use]
	pub fn node(&self) -> Option<NodeId> {
		match self {
			Self::Null => None,
			Self::Ipn { node, .. } => Some(NodeId(NodeName::Ipn(*node))),
			Self::Dtn(endpoint) if endpoint.is_group() => None,
			Self::Dtn(endpoint) => Some(NodeId(NodeName::Dtn(endpoint.node_name.clone()))),
		}
	}

	/// Whether this is a LocalNode endpoint, which has a meaning on its own
	/// node alone (RFC 9758 §5.4).
	///
	/// A bundle from another node that has one as its source or its destination
	/// is invalid. The receiver checks for it, because
	/// [`Bundle::decode`](crate::bundle::Bundle::decode) accepts it.
	#[must_use]
	pub fn is_local_node(&self) -> bool {
		matches!(self, Self::Ipn { node, .. } if node.get() == LOCAL_NODE)
	}

	/// The `ipn` endpoint of a fully qualified node number and a service. Node
	/// zero is the null endpoint with each service (RFC 9758 §3.4.1).
	fn ipn(node: u64, service: u64) -> Self {
		NonZeroU64::new(node).map_or(Self::Null, |node| Self::Ipn { node, service })
	}

	/// The fully qualified node number of two 32-bit numbers.
	fn qualified(allocator: u64, number: u64) -> Result<u64, BundleRefusal> {
		let allocator = u32::try_from(allocator).map_err(|_| BundleRefusal::InvalidEndpoint)?;
		let number = u32::try_from(number).map_err(|_| BundleRefusal::InvalidEndpoint)?;
		Ok(u64::from(allocator) << 32 | u64::from(number))
	}

	/// The allocator identifier and the node number of a fully qualified node
	/// number.
	const fn split(node: NonZeroU64) -> (u64, u64) {
		(node.get() >> 32, node.get() & 0xffff_ffff)
	}

	pub(super) fn read(reader: &mut Reader<'_>) -> Result<Self, BundleRefusal> {
		reader.array_of(2, |reader| match reader.unsigned()? {
			DTN => Self::read_dtn(reader),
			IPN => Self::read_ipn(reader),
			scheme => Err(BundleRefusal::UnknownScheme(scheme)),
		})
	}

	/// Reads the scheme-specific part of a `dtn` ID: the integer zero for
	/// `dtn:none`, or a text string.
	fn read_dtn(reader: &mut Reader<'_>) -> Result<Self, BundleRefusal> {
		if reader.at_text() {
			let ssp = reader.text()?;
			return Ok(Self::Dtn(DtnEndpoint::from_ssp(&ssp)?));
		}

		match reader.unsigned()? {
			0 => Ok(Self::Null),
			_ => Err(BundleRefusal::InvalidEndpoint),
		}
	}

	/// Reads the scheme-specific part of an `ipn` ID, which has two or three
	/// items (RFC 9758 §6.1).
	fn read_ipn(reader: &mut Reader<'_>) -> Result<Self, BundleRefusal> {
		let array = reader.array()?;
		let first = reader.unsigned()?;
		let second = reader.unsigned()?;
		if !reader.has_more(&array, 2) {
			reader.close(array, 2)?;
			return Ok(Self::ipn(first, second));
		}

		let service = reader.unsigned()?;
		reader.close(array, 3)?;
		Ok(Self::ipn(Self::qualified(first, second)?, service))
	}

	pub(super) fn write(&self, writer: &mut Writer) {
		match self {
			Self::Null => {
				writer.array(2);
				writer.unsigned(DTN);
				writer.unsigned(0);
			}
			Self::Dtn(DtnEndpoint { node_name, demux }) => Self::write_dtn(writer, node_name, demux),
			Self::Ipn { node, service } => Self::write_ipn(writer, *node, *service),
		}
	}

	fn write_dtn(writer: &mut Writer, node_name: &str, demux: &str) {
		writer.array(2);
		writer.unsigned(DTN);
		writer.text(["//", node_name, "/", demux]);
	}

	/// Writes an `ipn` ID in the form that RFC 9758 §6.1.2 recommends: two
	/// items for the default allocator, and three items for each other
	/// allocator.
	fn write_ipn(writer: &mut Writer, node: NonZeroU64, service: u64) {
		writer.array(2);
		writer.unsigned(IPN);
		match Self::split(node) {
			(0, number) => {
				writer.array(2);
				writer.unsigned(number);
			}
			(allocator, number) => {
				writer.array(3);
				writer.unsigned(allocator);
				writer.unsigned(number);
			}
		}
		writer.unsigned(service);
	}
}

/// The URI of the endpoint. A LocalNode endpoint has `!` as its node (RFC 9758
/// §4).
impl fmt::Display for EndpointId {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			Self::Null => f.write_str("dtn:none"),
			Self::Dtn(DtnEndpoint { node_name, demux }) => write!(f, "dtn://{node_name}/{demux}"),
			Self::Ipn { node, service } => match Self::split(*node) {
				(0, LOCAL_NODE) => write!(f, "ipn:!.{service}"),
				(0, number) => write!(f, "ipn:{number}.{service}"),
				(allocator, number) => write!(f, "ipn:{allocator}.{number}.{service}"),
			},
		}
	}
}

/// Reads a `dtn` or an `ipn` URI. The scheme name and the `none` of `dtn:none`
/// are in either case (RFC 3986 §3.1, RFC 5234 §2.3).
///
/// # Errors
///
/// - [`BundleRefusal::InvalidEndpoint`] -- the text is no URI of the two schemes.
impl FromStr for EndpointId {
	type Err = BundleRefusal;

	fn from_str(uri: &str) -> Result<Self, Self::Err> {
		let (scheme, ssp) = uri.split_once(':').ok_or(BundleRefusal::InvalidEndpoint)?;
		if scheme.eq_ignore_ascii_case("ipn") {
			return Self::from_ipn_ssp(ssp);
		}
		if !scheme.eq_ignore_ascii_case("dtn") {
			return Err(BundleRefusal::InvalidEndpoint);
		}
		if ssp.eq_ignore_ascii_case("none") {
			return Ok(Self::Null);
		}

		Ok(Self::Dtn(DtnEndpoint::from_ssp(ssp)?))
	}
}

impl EndpointId {
	/// Reads `[allocator "."] node "." service`, or `"!." service`.
	fn from_ipn_ssp(ssp: &str) -> Result<Self, BundleRefusal> {
		let (node, service) = ssp.rsplit_once('.').ok_or(BundleRefusal::InvalidEndpoint)?;
		let node = match node.split_once('.') {
			Some((allocator, number)) => Self::qualified(Self::number(allocator)?, Self::number(number)?)?,
			None if node == "!" => LOCAL_NODE,
			None => Self::qualified(0, Self::number(node)?)?,
		};

		Ok(Self::ipn(node, Self::number(service)?))
	}

	/// Reads a decimal number with no leading zero (RFC 9758 §4.1).
	fn number(text: &str) -> Result<u64, BundleRefusal> {
		let leading_zero = text.len() > 1 && text.starts_with('0');
		let digits = text.bytes().all(|octet| octet.is_ascii_digit());
		if leading_zero || !digits {
			return Err(BundleRefusal::InvalidEndpoint);
		}

		text.parse().map_err(|_| BundleRefusal::InvalidEndpoint)
	}
}

/// An endpoint of the `dtn` scheme: a node name, and a demux that names an
/// endpoint of that node (RFC 9171 §4.2.5.1.1).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DtnEndpoint {
	node_name: String,
	demux: String,
}

impl DtnEndpoint {
	/// The name of the node.
	#[must_use]
	pub fn node_name(&self) -> &str {
		&self.node_name
	}

	/// The demux. An empty demux names the administrative endpoint of the node,
	/// and a demux that starts with `~` names a group of nodes.
	#[must_use]
	pub fn demux(&self) -> &str {
		&self.demux
	}

	fn is_group(&self) -> bool {
		self.demux.starts_with('~')
	}

	/// Reads `"//" node-name "/" demux`.
	///
	/// A node name is a `reg-name` of RFC 3986 §3.2.2, which can be empty. Its
	/// characters are the characters of a URN string but `/`, `:`, and `@`.
	fn from_ssp(ssp: &str) -> Result<Self, BundleRefusal> {
		let path = ssp.strip_prefix("//").ok_or(BundleRefusal::InvalidEndpoint)?;
		let (node_name, demux) = path.split_once('/').ok_or(BundleRefusal::InvalidEndpoint)?;
		let is_reg_name = Urn::validate_nss(node_name).is_ok() && !node_name.contains([':', '@']);
		if !node_name.is_empty() && !is_reg_name {
			return Err(BundleRefusal::InvalidEndpoint);
		}
		if !demux.bytes().all(|octet| octet.is_ascii_graphic()) {
			return Err(BundleRefusal::InvalidEndpoint);
		}

		Ok(Self { node_name: node_name.into(), demux: demux.into() })
	}
}

/// The source of a bundle: an endpoint of one node, or the null endpoint of an
/// anonymous bundle (RFC 9171 §4.3.1).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct Source(EndpointId);

impl Source {
	pub(super) fn read(reader: &mut Reader<'_>) -> Result<Self, BundleRefusal> {
		match EndpointId::read(reader)? {
			EndpointId::Dtn(endpoint) if endpoint.is_group() => Err(BundleRefusal::NotANode),
			endpoint => Ok(Self(endpoint)),
		}
	}

	pub(super) const fn endpoint(&self) -> &EndpointId {
		&self.0
	}

	pub(super) const fn is_anonymous(&self) -> bool {
		matches!(self.0, EndpointId::Null)
	}

	/// Whether the source is an endpoint of `node`.
	pub(super) fn is_on(&self, node: &NodeId) -> bool {
		match (&self.0, &node.0) {
			(EndpointId::Ipn { node, .. }, NodeName::Ipn(number)) => node == number,
			(EndpointId::Dtn(endpoint), NodeName::Dtn(name)) => endpoint.node_name == *name,
			_ => false,
		}
	}
}

/// One node, which each singleton endpoint of that node identifies (RFC 9171
/// §4.2.5.2).
///
/// All services of an `ipn` node give the same `NodeId`, and so do all
/// singleton endpoints of a `dtn` node.
///
/// # Examples
///
/// ```
/// use tightbeam::bundle::{BundleRefusal, EndpointId, NodeId};
///
/// let node: NodeId = "ipn:12.0".parse()?;
/// let telemetry: EndpointId = "ipn:12.7".parse()?;
///
/// assert_eq!(telemetry.node(), Some(node));
/// assert_eq!(EndpointId::Null.node(), None);
/// # Ok::<(), BundleRefusal>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeId(NodeName);

/// The name of a node in its scheme.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum NodeName {
	Ipn(NonZeroU64),
	Dtn(String),
}

impl NodeId {
	/// The administrative endpoint of the node, which receives administrative
	/// records (RFC 9171 §4.2.5.2).
	#[must_use]
	pub fn administrative_endpoint(&self) -> EndpointId {
		match &self.0 {
			NodeName::Ipn(node) => EndpointId::Ipn { node: *node, service: 0 },
			NodeName::Dtn(name) => EndpointId::Dtn(DtnEndpoint { node_name: name.clone(), demux: String::new() }),
		}
	}

	/// Whether this is the LocalNode, which each node uses for itself.
	pub(super) fn is_local_node(&self) -> bool {
		matches!(&self.0, NodeName::Ipn(node) if node.get() == LOCAL_NODE)
	}

	/// Reads the endpoint ID of one node.
	pub(super) fn read(reader: &mut Reader<'_>) -> Result<Self, BundleRefusal> {
		match EndpointId::read(reader)? {
			EndpointId::Ipn { node, .. } => Ok(Self(NodeName::Ipn(node))),
			EndpointId::Dtn(endpoint) if !endpoint.is_group() => Ok(Self(NodeName::Dtn(endpoint.node_name))),
			EndpointId::Null | EndpointId::Dtn(_) => Err(BundleRefusal::NotANode),
		}
	}

	/// Writes the administrative endpoint of the node.
	pub(super) fn write(&self, writer: &mut Writer) {
		match &self.0 {
			NodeName::Ipn(node) => EndpointId::write_ipn(writer, *node, 0),
			NodeName::Dtn(name) => EndpointId::write_dtn(writer, name, ""),
		}
	}
}

/// Reads the URI of an endpoint of the node, which is the administrative
/// endpoint or another one.
///
/// # Errors
///
/// - [`BundleRefusal::InvalidEndpoint`] -- the text is no URI of the two schemes.
/// - [`BundleRefusal::NotANode`] -- the URI names the null endpoint or a group of nodes.
impl FromStr for NodeId {
	type Err = BundleRefusal;

	fn from_str(uri: &str) -> Result<Self, Self::Err> {
		uri.parse::<EndpointId>()?.node().ok_or(BundleRefusal::NotANode)
	}
}

/// The URI of the administrative endpoint.
impl fmt::Display for NodeId {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match &self.0 {
			NodeName::Ipn(node) => EndpointId::Ipn { node: *node, service: 0 }.fmt(f),
			NodeName::Dtn(name) => write!(f, "dtn://{name}/"),
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::tb_cases;
	use crate::testing::vectors::unhex;

	/// The endpoint that `encoding` holds.
	fn read(encoding: &str) -> Result<EndpointId, BundleRefusal> {
		let octets = unhex(encoding);
		let mut reader = Reader::new(&octets);
		let endpoint = EndpointId::read(&mut reader)?;

		reader.end()?;
		Ok(endpoint)
	}

	// The `ipn` rows are the recommended encodings of RFC 9758 Appendix B, and
	// `the_packed_example` is the example of its §6.1.2.
	tb_cases! {
		fn an_endpoint_has_one_written_form((uri, encoding): (&str, &str)) -> Result<(), BundleRefusal> {
			let endpoint: EndpointId = uri.parse()?;
			let mut writer = Writer::default();
			endpoint.write(&mut writer);

			assert_eq!(writer.into_octets(), unhex(encoding));
			assert_eq!(read(encoding)?, endpoint);
			assert_eq!(endpoint.to_string(), uri);
			Ok(())
		}
		cases {
			of_the_null_endpoint => ("dtn:none", "820100"),
			of_the_default_allocator => ("ipn:1.1", "8202820101"),
			of_another_allocator => ("ipn:977000.1.1", "8202831a000ee8680101"),
			the_packed_example => ("ipn:977000.100.1", "8202831a000ee868186401"),
			of_the_local_node => ("ipn:!.7", "8202821affffffff07"),
			of_a_dtn_service => ("dtn://n1/in", "8201672f2f6e312f696e"),
			of_a_dtn_node => ("dtn://n1/", "8201652f2f6e312f"),
			of_an_empty_node_name => ("dtn:///in", "8201652f2f2f696e"),
		}
	}

	tb_cases! {
		fn a_node_reads_from_the_uri_of_an_endpoint(
			(uri, node): (&str, Result<&str, BundleRefusal>)
		) {
			let read = uri.parse::<NodeId>().map(|node| node.to_string());
			assert_eq!(read, node.map(str::to_string));
		}
		cases {
			that_is_administrative => ("ipn:10.0", Ok("ipn:10.0")),
			of_an_application => ("ipn:10.7", Ok("ipn:10.0")),
			of_the_other_scheme => ("dtn://n1/in", Ok("dtn://n1/")),
			and_not_from_the_null_endpoint => ("dtn:none", Err(BundleRefusal::NotANode)),
			and_not_from_a_group => ("dtn://n1/~all", Err(BundleRefusal::NotANode)),
			and_not_from_another_scheme => ("urn:n1", Err(BundleRefusal::InvalidEndpoint)),
		}
	}

	// The second encodings that RFC 9758 Appendix B gives, and the invalid null
	// form of its §3.4.1.
	tb_cases! {
		fn a_second_form_reads_as_the_same_endpoint((encoding, uri): (&str, &str)) -> Result<(), BundleRefusal> {
			assert_eq!(read(encoding)?, uri.parse()?);
			Ok(())
		}
		cases {
			of_the_default_allocator => ("820283000101", "ipn:1.1"),
			of_another_allocator => ("8202821b000ee8680000000101", "ipn:977000.1.1"),
			of_two_null_items => ("8202820000", "dtn:none"),
			of_three_null_items => ("820283000000", "dtn:none"),
			of_node_zero_with_a_service => ("8202820005", "dtn:none"),
			of_indefinite_length => ("9f029f0101ffff", "ipn:1.1"),
			of_text_chunks => ("82017f622f2f636e312fff", "dtn://n1/"),
		}
	}

	tb_cases! {
		fn an_encoding_outside_the_schemes_is_refused((encoding, refusal): (&str, BundleRefusal)) {
			assert_eq!(read(encoding), Err(refusal));
		}
		cases {
			of_scheme_zero => ("820000", BundleRefusal::UnknownScheme(0)),
			of_scheme_three => ("820300", BundleRefusal::UnknownScheme(3)),
			of_a_dtn_integer_but_zero => ("820101", BundleRefusal::InvalidEndpoint),
			of_the_text_none => ("8201646e6f6e65", BundleRefusal::InvalidEndpoint),
			of_a_wide_allocator => ("8202831b00000001000000000101", BundleRefusal::InvalidEndpoint),
			of_a_wide_node_number => ("820283011b000000010000000001", BundleRefusal::InvalidEndpoint),
			of_one_ipn_item => ("82028101", BundleRefusal::Truncated),
			of_two_ipn_items_that_declare_one => ("8202810101", BundleRefusal::ItemCount),
			of_four_ipn_items => ("82028401010101", BundleRefusal::ItemCount),
			of_three_items => ("83010000", BundleRefusal::ItemCount),
		}
	}

	tb_cases! {
		fn a_text_outside_the_schemes_is_refused(uri: &str) {
			assert_eq!(uri.parse::<EndpointId>(), Err(BundleRefusal::InvalidEndpoint));
		}
		cases {
			with_no_scheme => "1.1",
			with_another_scheme => "http://n1/",
			with_no_slashes => "dtn:n1/in",
			with_no_name_delimiter => "dtn://n1",
			with_a_port => "dtn://n1:4556/",
			with_user_information => "dtn://user@n1/",
			with_a_bare_percent => "dtn://n%1/",
			with_a_query_in_the_name => "dtn://n?1/",
			with_an_ip_literal => "dtn://[n1]/",
			with_a_space => "dtn://n1/a b",
			with_a_letter_past_ascii => "dtn://n1/é",
			with_a_control_character => "dtn://n1/a\u{7}",
			with_one_number => "ipn:1",
			with_four_numbers => "ipn:1.1.1.1",
			with_no_service => "ipn:1.",
			with_a_leading_zero => "ipn:01.1",
			with_a_sign => "ipn:+1.1",
			with_a_wide_node_number => "ipn:4294967296.1",
			with_a_service_past_64_bits => "ipn:1.18446744073709551616",
			with_a_local_node_of_an_allocator => "ipn:1.!.1",
		}
	}

	tb_cases! {
		fn a_text_reads_as_its_endpoint((uri, written): (&str, &str)) -> Result<(), BundleRefusal> {
			assert_eq!(uri.parse::<EndpointId>()?.to_string(), written);
			Ok(())
		}
		cases {
			with_an_upper_case_ipn_scheme => ("IPN:1.1", "ipn:1.1"),
			with_an_upper_case_dtn_scheme => ("DTN://n1/In", "dtn://n1/In"),
			with_an_upper_case_null_endpoint => ("DTN:NONE", "dtn:none"),
			with_the_default_allocator => ("ipn:0.1.1", "ipn:1.1"),
			with_the_local_node_in_digits => ("ipn:4294967295.1", "ipn:!.1"),
			with_the_null_node => ("ipn:0.0", "dtn:none"),
			with_a_percent_encoded_name => ("dtn://n%2F1/", "dtn://n%2F1/"),
			with_marks_in_the_name => ("dtn://a-b.c_d~e/", "dtn://a-b.c_d~e/"),
			with_marks_in_the_demux => ("dtn://n1/a?b#c", "dtn://n1/a?b#c"),
			with_a_service_past_32_bits => ("ipn:1.4294967296", "ipn:1.4294967296"),
			with_the_local_node_number_under_an_allocator => ("ipn:1.4294967295.1", "ipn:1.4294967295.1"),
		}
	}

	#[test]
	fn a_dtn_endpoint_gives_its_names() -> Result<(), BundleRefusal> {
		let endpoint = DtnEndpoint::from_ssp("//n1/in/a")?;
		assert_eq!((endpoint.node_name(), endpoint.demux()), ("n1", "in/a"));
		Ok(())
	}

	tb_cases! {
		fn an_endpoint_names_its_node((uri, node): (&str, Option<&str>)) -> Result<(), BundleRefusal> {
			let named = uri.parse::<EndpointId>()?.node();
			let administrative = named.as_ref().map(NodeId::administrative_endpoint);
			assert_eq!(administrative.map(|endpoint| endpoint.to_string()).as_deref(), node);
			assert_eq!(named.map(|node| node.to_string()).as_deref(), node);
			Ok(())
		}
		cases {
			of_an_ipn_service => ("ipn:977000.12.7", Some("ipn:977000.12.0")),
			of_a_dtn_service => ("dtn://n1/in", Some("dtn://n1/")),
			of_no_node => ("dtn:none", None),
			of_a_group => ("dtn://n1/~news", None),
			of_a_dtn_service_with_a_later_tilde => ("dtn://n1/a~b", Some("dtn://n1/")),
		}
	}

	tb_cases! {
		fn a_local_node_endpoint_is_known((uri, local): (&str, bool)) -> Result<(), BundleRefusal> {
			assert_eq!(uri.parse::<EndpointId>()?.is_local_node(), local);
			Ok(())
		}
		cases {
			of_the_local_node => ("ipn:!.1", true),
			of_an_allocated_node => ("ipn:1.1", false),
			of_the_same_number_under_an_allocator => ("ipn:1.4294967295.1", false),
			of_a_dtn_node => ("dtn://n1/", false),
		}
	}
}
