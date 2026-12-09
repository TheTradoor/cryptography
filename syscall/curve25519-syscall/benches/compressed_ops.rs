//! Compare syscall entry points with their previous solana-ed25519 implementation.

use {
    criterion::{criterion_group, criterion_main, Criterion},
    solana_curve25519_syscall::{
        curve25519_edwards_addition, curve25519_edwards_point_validation,
        curve25519_edwards_subtraction, curve25519_ristretto_addition,
        curve25519_ristretto_subtraction, PodEdwardsPoint, PodRistrettoPoint, Version,
    },
    solana_ed25519::{
        edwards::{CompressedEdwardsY, EdwardsPoint},
        ristretto::{CompressedRistretto, RistrettoPoint},
        scalar::Scalar,
    },
    std::{fmt::Debug, hint::black_box},
};

type Pair = ([u8; 32], [u8; 32]);

fn compare<T: Debug + PartialEq>(
    c: &mut Criterion,
    name: &str,
    inputs: &[Pair],
    decompress: impl Fn(&Pair) -> T,
    syscall: impl Fn(&Pair) -> T,
) {
    for pair in inputs {
        assert_eq!(decompress(pair), syscall(pair));
    }
    let mut group = c.benchmark_group(name);
    group.bench_function("decompress", |b| {
        let mut index = 0;
        b.iter(|| {
            let result = decompress(black_box(&inputs[index]));
            index = (index + 1) % inputs.len();
            result
        });
    });
    group.bench_function("syscall", |b| {
        let mut index = 0;
        b.iter(|| {
            let result = syscall(black_box(&inputs[index]));
            index = (index + 1) % inputs.len();
            result
        });
    });
}

fn compressed_ops(c: &mut Criterion) {
    let edwards: Vec<_> = (1..=64u64)
        .map(|i| {
            (
                EdwardsPoint::mul_base(&Scalar::from(i))
                    .compress()
                    .to_bytes(),
                EdwardsPoint::mul_base(&Scalar::from(i + 64))
                    .compress()
                    .to_bytes(),
            )
        })
        .collect();
    let ristretto: Vec<_> = (1..=64u64)
        .map(|i| {
            (
                RistrettoPoint::mul_base(&Scalar::from(i))
                    .compress()
                    .to_bytes(),
                RistrettoPoint::mul_base(&Scalar::from(i + 64))
                    .compress()
                    .to_bytes(),
            )
        })
        .collect();
    compare(
        c,
        "edwards/validate",
        &edwards,
        |(a, _)| CompressedEdwardsY(*a).decompress().is_some(),
        |(a, _)| curve25519_edwards_point_validation(Version::V0, &PodEdwardsPoint(*a)),
    );
    compare(
        c,
        "edwards/add",
        &edwards,
        |(a, b)| {
            Some(
                (CompressedEdwardsY(*a).decompress()? + CompressedEdwardsY(*b).decompress()?)
                    .compress()
                    .to_bytes(),
            )
        },
        |(a, b)| {
            curve25519_edwards_addition(Version::V0, &PodEdwardsPoint(*a), &PodEdwardsPoint(*b))
                .map(|point| point.0)
        },
    );
    compare(
        c,
        "edwards/subtract",
        &edwards,
        |(a, b)| {
            Some(
                (CompressedEdwardsY(*a).decompress()? - CompressedEdwardsY(*b).decompress()?)
                    .compress()
                    .to_bytes(),
            )
        },
        |(a, b)| {
            curve25519_edwards_subtraction(Version::V0, &PodEdwardsPoint(*a), &PodEdwardsPoint(*b))
                .map(|point| point.0)
        },
    );
    compare(
        c,
        "ristretto/add",
        &ristretto,
        |(a, b)| {
            Some(
                (CompressedRistretto(*a).decompress()? + CompressedRistretto(*b).decompress()?)
                    .compress()
                    .to_bytes(),
            )
        },
        |(a, b)| {
            curve25519_ristretto_addition(
                Version::V0,
                &PodRistrettoPoint(*a),
                &PodRistrettoPoint(*b),
            )
            .map(|point| point.0)
        },
    );
    compare(
        c,
        "ristretto/subtract",
        &ristretto,
        |(a, b)| {
            Some(
                (CompressedRistretto(*a).decompress()? - CompressedRistretto(*b).decompress()?)
                    .compress()
                    .to_bytes(),
            )
        },
        |(a, b)| {
            curve25519_ristretto_subtraction(
                Version::V0,
                &PodRistrettoPoint(*a),
                &PodRistrettoPoint(*b),
            )
            .map(|point| point.0)
        },
    );
}

criterion_group!(benches, compressed_ops);
criterion_main!(benches);
