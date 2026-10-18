// crates that we are using
use core::ptr;
use core::sync::atomic::{compiler_fence,Ordering};

/// Volatile zeroization helpers to prevent Dead Store Elimination
#[inline(never)]
fn volatile_zeroize_u32(words:&mut [u32]) {
	for w in words.iter_mut() {
		unsafe {
			ptr::write_volatile(&w,0u32);
		}
	}
	compiler_fence(Ordering::SeqCst);
}
#[inline(never)]
fn volatile_zeroize_bytes(bytes: &mut [u8]) {
	for b in bytes.iter_mut() {
		unsafe {
			ptr::write_volatile(b,0u8);
		}
	}
	compiler_fence(Ordering::SeqCst);
}

			
