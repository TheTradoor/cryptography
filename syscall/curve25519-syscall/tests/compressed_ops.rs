//! Compare the public syscall entry points with curve25519-dalek 4.1.3.
//! The reference uses separate decompression, group arithmetic and compression.

use {
    curve25519_dalek::{
        constants::{ED25519_BASEPOINT_POINT, EIGHT_TORSION, RISTRETTO_BASEPOINT_POINT},
        edwards::{CompressedEdwardsY, EdwardsPoint},
        ristretto::{CompressedRistretto, RistrettoPoint},
        scalar::Scalar,
        traits::Identity,
    },
    proptest::prelude::*,
    solana_curve25519_syscall::{
        curve25519_edwards_addition, curve25519_edwards_point_validation,
        curve25519_edwards_subtraction, curve25519_ristretto_addition,
        curve25519_ristretto_point_validation, curve25519_ristretto_subtraction, PodEdwardsPoint,
        PodRistrettoPoint, Version,
    },
};

fn check_edwards(left: [u8; 32], right: [u8; 32]) {
    let decoded_left = CompressedEdwardsY(left).decompress();
    let decoded_right = CompressedEdwardsY(right).decompress();
    assert_eq!(
        curve25519_edwards_point_validation(Version::V0, &PodEdwardsPoint(left)),
        decoded_left.is_some(),
        "Edwards validation"
    );
    assert_eq!(
        curve25519_edwards_addition(Version::V0, &PodEdwardsPoint(left), &PodEdwardsPoint(right))
            .map(|point| point.0),
        decoded_left
            .zip(decoded_right)
            .map(|(a, b)| (a + b).compress().to_bytes()),
        "Edwards addition"
    );
    assert_eq!(
        curve25519_edwards_subtraction(
            Version::V0,
            &PodEdwardsPoint(left),
            &PodEdwardsPoint(right)
        )
        .map(|point| point.0),
        decoded_left
            .zip(decoded_right)
            .map(|(a, b)| (a - b).compress().to_bytes()),
        "Edwards subtraction"
    );
}

fn check_ristretto(left: [u8; 32], right: [u8; 32]) {
    let decoded_left = CompressedRistretto(left).decompress();
    let decoded_right = CompressedRistretto(right).decompress();
    assert_eq!(
        curve25519_ristretto_point_validation(Version::V0, &PodRistrettoPoint(left)),
        decoded_left.is_some(),
        "Ristretto validation"
    );
    assert_eq!(
        curve25519_ristretto_addition(
            Version::V0,
            &PodRistrettoPoint(left),
            &PodRistrettoPoint(right)
        )
        .map(|point| point.0),
        decoded_left
            .zip(decoded_right)
            .map(|(a, b)| (a + b).compress().to_bytes()),
        "Ristretto addition"
    );
    assert_eq!(
        curve25519_ristretto_subtraction(
            Version::V0,
            &PodRistrettoPoint(left),
            &PodRistrettoPoint(right),
        )
        .map(|point| point.0),
        decoded_left
            .zip(decoded_right)
            .map(|(a, b)| (a - b).compress().to_bytes()),
        "Ristretto subtraction"
    );
}

proptest! {
    #[test]
    fn edwards_arbitrary_encodings(left in any::<[u8; 32]>(), right in any::<[u8; 32]>()) {
        check_edwards(left, right);
        // A valid peer exercises rejection of either operand independently.
        let basepoint = ED25519_BASEPOINT_POINT.compress().to_bytes();
        check_edwards(left, basepoint);
        check_edwards(basepoint, left);
    }

    #[test]
    fn ristretto_arbitrary_encodings(left in any::<[u8; 32]>(), right in any::<[u8; 32]>()) {
        check_ristretto(left, right);
        let basepoint = RISTRETTO_BASEPOINT_POINT.compress().to_bytes();
        check_ristretto(left, basepoint);
        check_ristretto(basepoint, left);
    }

    #[test]
    fn edwards_valid_points(
        left_scalar in any::<[u8; 32]>(),
        right_scalar in any::<[u8; 32]>(),
        left_torsion in 0usize..8,
        right_torsion in 0usize..8,
    ) {
        // Include every torsion coset, not just the prime-order subgroup.
        let left = EdwardsPoint::mul_base(&Scalar::from_bytes_mod_order(left_scalar))
            + EIGHT_TORSION[left_torsion];
        let right = EdwardsPoint::mul_base(&Scalar::from_bytes_mod_order(right_scalar))
            + EIGHT_TORSION[right_torsion];
        let encoded = left.compress().to_bytes();
        check_edwards(encoded, right.compress().to_bytes());
        check_edwards(encoded, encoded);
        check_edwards(encoded, (-left).compress().to_bytes());
        check_edwards(encoded, EdwardsPoint::identity().compress().to_bytes());
    }

    #[test]
    fn ristretto_valid_points(left in any::<[u8; 64]>(), right in any::<[u8; 64]>()) {
        // Arbitrary encodings mostly fail to decompress; generate valid peers too.
        let left = RistrettoPoint::from_uniform_bytes(&left);
        let right = RistrettoPoint::from_uniform_bytes(&right);
        let encoded = left.compress().to_bytes();
        check_ristretto(encoded, right.compress().to_bytes());
        check_ristretto(encoded, encoded);
        check_ristretto(encoded, (-left).compress().to_bytes());
        check_ristretto(encoded, RistrettoPoint::identity().compress().to_bytes());
    }
}

#[test]
fn edwards_noncanonical_encodings() {
    // Exhaust all y >= p encodings, including invalid y and both sign bits.
    // Test them against each other and the eight small-order points.
    let mut encodings = Vec::new();
    for y in 0u8..19 {
        for sign in [0, 0x80] {
            let mut bytes = [0xff; 32];
            bytes[0] = 0xed + y;
            bytes[31] = 0x7f | sign;
            encodings.push(bytes);
        }
    }
    encodings.extend(EIGHT_TORSION.map(|point| point.compress().to_bytes()));
    for left in &encodings {
        for right in &encodings {
            check_edwards(*left, *right);
        }
    }
}
