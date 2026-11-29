use criterion::{black_box, criterion_group, criterion_main, Criterion, Throughput};
use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;
use stverify::{generate_keypair, hash_safetensors, sign_dir, verify_dir, verify_single};

fn create_synthetic_shard(path: &std::path::Path, payload_size: usize) -> usize {
    let header_json = br#"{"weight":{"dtype":"F16","shape":[1024,1024],"data_offsets":[0,2097152]}}"#;
    let header_len = header_json.len() as u64;

    let mut file = File::create(path).expect("create synthetic shard");
    file.write_all(&header_len.to_le_bytes()).unwrap();
    file.write_all(header_json).unwrap();

    // Write deterministic payload in 64KB chunks to avoid huge allocation
    let chunk = vec![0xA5u8; 64 * 1024];
    let mut remaining = payload_size;
    while remaining > 0 {
        let to_write = remaining.min(chunk.len());
        file.write_all(&chunk[..to_write]).unwrap();
        remaining -= to_write;
    }
    file.flush().unwrap();
    8 + header_json.len() + payload_size
}

fn bench_single_shard_hash(c: &mut Criterion) {
    let temp_dir = std::env::temp_dir().join("stverify_bench_single");
    let _ = fs::remove_dir_all(&temp_dir);
    fs::create_dir_all(&temp_dir).unwrap();

    let shard_path = temp_dir.join("model.safetensors");
    let total_bytes = create_synthetic_shard(&shard_path, 32 * 1024 * 1024); // 32 MiB

    let mut group = c.benchmark_group("stverify_single_shard");
    group.throughput(Throughput::Bytes(total_bytes as u64));
    group.sample_size(20);

    group.bench_function("hash_safetensors_32MiB", |b| {
        b.iter(|| {
            let digest = hash_safetensors(black_box(&shard_path)).expect("hash ok");
            black_box(digest);
        })
    });

    group.finish();
    let _ = fs::remove_dir_all(&temp_dir);
}

fn bench_parallel_multishard_verify(c: &mut Criterion) {
    let temp_dir = std::env::temp_dir().join("stverify_bench_multishard");
    let _ = fs::remove_dir_all(&temp_dir);
    let model_dir = temp_dir.join("llama-70b-mock");
    fs::create_dir_all(&model_dir).unwrap();

    let mut total_bytes: usize = 0;
    let shard_count = 8;
    let shard_payload = 8 * 1024 * 1024; // 8 MiB per shard = 64 MiB total

    for i in 1..=shard_count {
        let shard_name = format!("model-{:05}-of-{:05}.safetensors", i, shard_count);
        total_bytes += create_synthetic_shard(&model_dir.join(shard_name), shard_payload);
    }

    let priv_path = temp_dir.join("signing.priv");
    let pub_path = temp_dir.join("signing.pub");
    generate_keypair(priv_path.to_str().unwrap(), pub_path.to_str().unwrap()).unwrap();
    sign_dir(&model_dir, priv_path.to_str().unwrap()).unwrap();

    let mut group = c.benchmark_group("stverify_parallel_multishard");
    group.throughput(Throughput::Bytes(total_bytes as u64));
    group.sample_size(20);

    group.bench_function("verify_dir_8x8MiB_rayon", |b| {
        b.iter(|| {
            let count = verify_dir(black_box(&model_dir), black_box(pub_path.to_str().unwrap()))
                .expect("verify_dir ok");
            black_box(count);
        })
    });

    group.finish();
    let _ = fs::remove_dir_all(&temp_dir);
}

fn bench_ed25519_verify_overhead(c: &mut Criterion) {
    let temp_dir = std::env::temp_dir().join("stverify_bench_ed25519");
    let _ = fs::remove_dir_all(&temp_dir);
    fs::create_dir_all(&temp_dir).unwrap();

    let shard_path: PathBuf = temp_dir.join("small.safetensors");
    create_synthetic_shard(&shard_path, 4096); // 4 KiB to isolate Ed25519 verify cost

    let priv_path = temp_dir.join("signing.priv");
    let pub_path = temp_dir.join("signing.pub");
    let sig_path = temp_dir.join("small.sig");
    generate_keypair(priv_path.to_str().unwrap(), pub_path.to_str().unwrap()).unwrap();
    stverify::sign_single(
        &shard_path,
        priv_path.to_str().unwrap(),
        sig_path.to_str().unwrap(),
    )
    .unwrap();

    c.bench_function("verify_single_4KiB_ed25519", |b| {
        b.iter(|| {
            let digest = verify_single(
                black_box(&shard_path),
                black_box(pub_path.to_str().unwrap()),
                black_box(sig_path.to_str().unwrap()),
            )
            .expect("verify_single ok");
            black_box(digest);
        })
    });

    let _ = fs::remove_dir_all(&temp_dir);
}

criterion_group!(
    benches,
    bench_single_shard_hash,
    bench_parallel_multishard_verify,
    bench_ed25519_verify_overhead
);
criterion_main!(benches);
