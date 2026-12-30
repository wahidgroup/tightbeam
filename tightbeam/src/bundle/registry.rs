//! The macro that declares an enum over the codes of an IANA registry.

/// Declares an enum with one variant for each code that the crate names, and a
/// last variant, `Other`, for each other code.
///
/// `From<u64>` is the one way to an `Other` outside the crate, so one code has
/// one value.
macro_rules! registry {
	(
		$(#[$meta:meta])*
		pub enum $name:ident {
			$( $(#[$doc:meta])* $variant:ident = $code:literal, )+
		}
	) => {
		$(#[$meta])*
		#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
		#[non_exhaustive]
		pub enum $name {
			$( $(#[$doc])* $variant, )+
			/// Each other code, which [`From<u64>`](From) takes.
			#[non_exhaustive]
			Other(u64),
		}

		impl $name {
			/// The code on the wire.
			#[must_use]
			pub const fn code(self) -> u64 {
				match self {
					$( Self::$variant => $code, )+
					Self::Other(code) => code,
				}
			}
		}

		impl From<u64> for $name {
			fn from(code: u64) -> Self {
				match code {
					$( $code => Self::$variant, )+
					_ => Self::Other(code),
				}
			}
		}
	};
}

pub(super) use registry;
