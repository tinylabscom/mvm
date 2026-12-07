//! V3 mailbox: the bounded reader and writer every record is built from.

use mvm_contract::protocol::mailbox::v3::wire::{Reader, WireError, Writer, strictly_ascending};

fn put(w: &mut Writer, v: &u8) -> Result<(), WireError> {
    w.u8(*v);
    Ok(())
}

#[test]
fn refuses_a_length_beyond_the_input() {
    assert_eq!(
        Reader::new(&[0xFF, 0xFF, 1]).var16(65_535),
        Err(WireError::Truncated)
    );
}

#[test]
fn refuses_a_length_beyond_the_bound() {
    assert_eq!(
        Reader::new(&[0, 5, 1, 2, 3, 4, 5]).var16(4),
        Err(WireError::TooLong)
    );
}

#[test]
fn refuses_a_huge_body_length_without_allocating() {
    assert_eq!(
        Reader::new(&[0xFF; 4]).var32(2_097_180),
        Err(WireError::TooLong)
    );
}

#[test]
fn refuses_a_short_length_prefix() {
    assert_eq!(Reader::new(&[0]).var16(10), Err(WireError::Truncated));
    assert_eq!(Reader::new(&[0, 0, 0]).var32(10), Err(WireError::Truncated));
}

#[test]
fn presence_is_zero_or_one() {
    assert_eq!(
        Reader::new(&[2]).option(|r| r.u8()),
        Err(WireError::BadPresence)
    );
    assert_eq!(Reader::new(&[0]).option(|r| r.u8()), Ok(None));
    assert_eq!(Reader::new(&[1, 9]).option(|r| r.u8()), Ok(Some(9)));
}

#[test]
fn refuses_trailing_bytes() {
    assert_eq!(Reader::new(&[0]).finish(), Err(WireError::TrailingBytes));
    assert_eq!(Reader::new(&[]).finish(), Ok(()));
}

#[test]
fn refuses_duplicates_and_disorder() {
    for v in [[1u8, 1], [2, 1]] {
        assert_eq!(strictly_ascending(v.iter()), Err(WireError::Unordered));
    }
    assert_eq!(strictly_ascending([1u8, 2, 3].iter()), Ok(()));
    assert_eq!(strictly_ascending(core::iter::empty::<u8>()), Ok(()));
}

#[test]
fn integers_are_big_endian() {
    let mut r = Reader::new(&[1, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 4]);
    assert_eq!(
        (r.u8(), r.u16(), r.u32(), r.u64()),
        (Ok(1), Ok(2), Ok(3), Ok(4))
    );
    assert_eq!(r.finish(), Ok(()));
    let mut w = Writer::new();
    w.u8(1);
    w.u16(2);
    w.u32(3);
    w.u64(4);
    assert_eq!(
        w.into_bytes(),
        [1, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 4]
    );
}

#[test]
fn fixed_arrays_need_all_their_bytes() {
    assert_eq!(Reader::new(&[1, 2]).array::<3>(), Err(WireError::Truncated));
    assert_eq!(Reader::new(&[1, 2, 3]).array::<3>(), Ok([1, 2, 3]));
}

#[test]
fn list_count_is_bounded_before_entries_are_read() {
    // Count 200 with no entries behind it: refused as a bad count, never read.
    assert_eq!(
        Reader::new(&[200]).list8(1, 18, |r| r.u8()),
        Err(WireError::BadCount)
    );
    assert_eq!(
        Reader::new(&[0]).list8(1, 18, |r| r.u8()),
        Err(WireError::BadCount)
    );
    assert_eq!(
        Reader::new(&[0, 3]).list16(1, 256, |r| r.u8()),
        Err(WireError::Truncated)
    );
    assert_eq!(
        Reader::new(&[2, 7, 8]).list8(1, 18, |r| r.u8()),
        Ok(vec![7, 8])
    );
    assert_eq!(
        Reader::new(&[0, 0, 1]).list16(1, 256, |r| r.u8()),
        Err(WireError::BadCount)
    );
}

#[test]
fn writer_round_trips_variable_and_optional_fields() {
    let mut w = Writer::new();
    w.var16(b"ab", 4).unwrap();
    w.var32(b"cde", 4).unwrap();
    w.option(Some(&7u8), |w, v| {
        w.u8(*v);
        Ok(())
    })
    .unwrap();
    w.option(None::<&u8>, |w, v| {
        w.u8(*v);
        Ok(())
    })
    .unwrap();
    let bytes = w.into_bytes();
    let mut r = Reader::new(&bytes);
    assert_eq!(r.var16(4), Ok(&b"ab"[..]));
    assert_eq!(r.var32(4), Ok(&b"cde"[..]));
    assert_eq!(r.option(|r| r.u8()), Ok(Some(7)));
    assert_eq!(r.option(|r| r.u8()), Ok(None));
    assert_eq!(r.finish(), Ok(()));
}

#[test]
fn writer_refuses_what_the_reader_would() {
    assert_eq!(Writer::new().var16(&[0; 5], 4), Err(WireError::TooLong));
    assert_eq!(
        Writer::new().var16(&vec![0; 65_536], 70_000),
        Err(WireError::TooLong)
    );
    assert_eq!(Writer::new().var32(&[0; 5], 4), Err(WireError::TooLong));
    let mut w = Writer::new();
    assert_eq!(w.list8(&[1u8; 3], 1, 2, put), Err(WireError::BadCount));
    assert_eq!(w.list8(&[] as &[u8], 1, 2, put), Err(WireError::BadCount));
    assert_eq!(
        w.list16(&vec![0u8; 257], 1, 256, put),
        Err(WireError::BadCount)
    );
}
