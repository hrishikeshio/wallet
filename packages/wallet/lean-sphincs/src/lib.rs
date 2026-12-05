//! A C interface over leanVM's `lean_sphincs`, unmodified.
//! One shared buffer: seed (32) | message (32) | public key (32) | signature (7740).
use lean_sphincs::*;

const BUF: usize = 32 + 32 + PUB_KEY_SIZE + SIG_SIZE;
static mut IO: [u8; BUF] = [0; BUF];

fn io() -> &'static mut [u8; BUF] {
    // Single-threaded module: each call has the buffer to itself.
    unsafe { &mut *core::ptr::addr_of_mut!(IO) }
}
fn part<const L: usize>(at: usize) -> [u8; L] {
    io()[at..at + L].try_into().unwrap()
}

#[unsafe(no_mangle)]
pub extern "C" fn buffer() -> *const u8 {
    core::ptr::addr_of!(IO) as *const u8
}
#[unsafe(no_mangle)]
pub extern "C" fn buffer_len() -> u32 {
    BUF as u32
}
#[unsafe(no_mangle)]
pub extern "C" fn ls_keygen() {
    let pk = key_gen(&part::<32>(0));
    io()[64..96].copy_from_slice(&pk.to_bytes());
}
#[unsafe(no_mangle)]
pub extern "C" fn ls_sign() {
    let sig = sign(&part::<32>(0), &part::<32>(32));
    io()[96..].copy_from_slice(&sig.to_bytes());
}
#[unsafe(no_mangle)]
pub extern "C" fn ls_verify() -> u32 {
    let pk = LeanSphincsPublicKey::from_bytes(&part::<32>(64));
    let sig = LeanSphincsSignature::from_bytes(&part::<SIG_SIZE>(96));
    verify(&pk, &part::<32>(32), &sig) as u32
}
/// Overwrites the whole buffer.
#[unsafe(no_mangle)]
pub extern "C" fn clear() {
    for b in io().iter_mut() {
        unsafe { core::ptr::write_volatile(b, 0) }
    }
}
