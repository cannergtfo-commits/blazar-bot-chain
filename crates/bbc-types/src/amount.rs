//! Native-coin amounts in base units. All arithmetic is checked; there is no way to
//! overflow or underflow silently.

/// An amount of BBC in base units (10^-18 BBC).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Amount(pub u128);

impl Amount {
    /// Zero.
    pub const ZERO: Amount = Amount(0);

    /// Whole BBC to base units, `None` on overflow.
    pub fn from_bbc(whole: u128) -> Option<Amount> {
        whole.checked_mul(crate::BASE_UNITS_PER_BBC).map(Amount)
    }

    /// Checked addition.
    pub fn checked_add(self, rhs: Amount) -> Option<Amount> {
        self.0.checked_add(rhs.0).map(Amount)
    }

    /// Checked subtraction.
    pub fn checked_sub(self, rhs: Amount) -> Option<Amount> {
        self.0.checked_sub(rhs.0).map(Amount)
    }

    /// Checked multiplication by a scalar (e.g. gas * price).
    pub fn checked_mul(self, rhs: u128) -> Option<Amount> {
        self.0.checked_mul(rhs).map(Amount)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checked_ops() {
        assert_eq!(Amount(u128::MAX).checked_add(Amount(1)), None);
        assert_eq!(Amount(0).checked_sub(Amount(1)), None);
        assert_eq!(
            Amount::from_bbc(2).unwrap().0,
            2 * crate::BASE_UNITS_PER_BBC
        );
    }
}
