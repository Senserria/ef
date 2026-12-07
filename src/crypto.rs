use std::{
    thread,
};
use chacha20poly1305::{aead::{Aead, KeyInit, Payload}, ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use rand::{rngs::OsRng};
use sha2::{ Sha256};
use x25519_dalek::{EphemeralSecret, PublicKey, StaticSecret};
use crate::error::{bail, Res};
use crate::utils::{STANZA, rand_bytes};
pub(crate) fn derive_kek(shared: &[u8; 32], eph: &[u8; 32], rcpt: &[u8; 32]) -> [u8; 32] {
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(eph);
    salt[32..].copy_from_slice(rcpt);
    let mut out = [0u8; 32];
    Hkdf::<Sha256>::new(Some(&salt), shared)
        .expand(b"ef-v1-kek", &mut out)
        .unwrap();
    out
}

pub(crate) fn subkey(fk: &[u8; 32], info: &[u8]) -> [u8; 32] {
    let mut o = [0u8; 32];
    Hkdf::<Sha256>::new(None, fk).expand(info, &mut o).unwrap();
    o
}

/// 为一个接收方封装文件密钥：ECDH(临时私钥, 接收方公钥) -> HKDF -> AEAD
pub(crate) fn wrap_for(fk: &[u8; 32], rcpt: &PublicKey) -> Res<[u8; STANZA]> {
    let eph = EphemeralSecret::random_from_rng(OsRng);
    let eph_pub = PublicKey::from(&eph);
    let shared = eph.diffie_hellman(rcpt);
    if !shared.was_contributory() {
        return bail("公钥无效");
    }
    let kek = derive_kek(shared.as_bytes(), eph_pub.as_bytes(), rcpt.as_bytes());
    let nonce: [u8; 12] = rand_bytes();
    let ct = ChaCha20Poly1305::new(Key::from_slice(&kek))
        .encrypt(Nonce::from_slice(&nonce), &fk[..])
        .map_err(|_| "密钥封装失败")?;
    let mut out = [0u8; STANZA];
    out[..32].copy_from_slice(eph_pub.as_bytes());
    out[32..44].copy_from_slice(&nonce);
    out[44..].copy_from_slice(&ct);
    Ok(out)
}

/// 用本机私钥尝试解开任意一个 stanza
pub(crate) fn unwrap_fk(sk: &StaticSecret, stanzas: &[[u8; STANZA]]) -> Option<[u8; 32]> {
    let my_pub = PublicKey::from(sk);
    for s in stanzas {
        let mut eph = [0u8; 32];
        eph.copy_from_slice(&s[..32]);
        let shared = sk.diffie_hellman(&PublicKey::from(eph));
        if !shared.was_contributory() {
            continue;
        }
        let kek = derive_kek(shared.as_bytes(), &eph, my_pub.as_bytes());
        if let Ok(pt) = ChaCha20Poly1305::new(Key::from_slice(&kek))
            .decrypt(Nonce::from_slice(&s[32..44]), &s[44..])
        {
            if pt.len() == 32 {
                let mut fk = [0u8; 32];
                fk.copy_from_slice(&pt);
                return Some(fk);
            }
        }
    }
    None
}

pub(crate) fn chunk_nonce(prefix: &[u8; 4], idx: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[..4].copy_from_slice(prefix);
    n[4..].copy_from_slice(&idx.to_be_bytes());
    n
}

// AAD = 是否最后一块，防止截断/重排
pub(crate) fn seal_chunk(c: &ChaCha20Poly1305, prefix: &[u8; 4], idx: u64, last: bool, data: &[u8]) -> Result<Vec<u8>, String> {
    c.encrypt(
        Nonce::from_slice(&chunk_nonce(prefix, idx)),
        Payload { msg: data, aad: &[last as u8] },
    )
        .map_err(|_| "加密失败".to_string())
}

pub(crate) fn open_chunk(c: &ChaCha20Poly1305, prefix: &[u8; 4], idx: u64, last: bool, data: &[u8]) -> Result<Vec<u8>, String> {
    c.decrypt(
        Nonce::from_slice(&chunk_nonce(prefix, idx)),
        Payload { msg: data, aad: &[last as u8] },
    )
        .map_err(|_| "数据块校验失败：文件已损坏或被篡改".to_string())
}

pub(crate) fn n_threads() -> usize {
    thread::available_parallelism().map(|n| n.get()).unwrap_or(4)
}

