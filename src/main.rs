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

			
// this is function for Constant-time 16 byte tag verification
// prevents timing side-channel leaks
// return type of this function is boolean (true or false)
pub fn constant_time_eq_16(a:&[u8;16],b:&[u8;16]) -> bool {
	let mut diff: u8 = 0;
	// calculating the difference between bytes
	for in 0..16 {
		diff |= a[i] ^ b[i];
	}
	
	let barrier = unsafe { ptr::read_volatile(&diff) };
	barrier == 0
}
// now construcnting the poly1305 structure here using rfc8439
// This is a Stateful RFC 8439 poly1305 authenticator 

pub struct Poly1305 {
	/// This is a clamped 128-bit 'r' split into five 26-bit limbs
	r: [u32;5],
	/// Precomputed '5*r[1..5] for fast modular reducton
	r5:[u32;4],
	/// this is a 128-bit secret pad 's' stored as four 32-bit little-endian words.
	s:[u32;4],
	// this is 130-bit accumulator 'h' split into five 26-bit limbs
	h: [u32;5],
	/// Partial block buffere for streaming updates
	// like giving poly1305 an stream of messages to do the task 
	// instead of one direct message to authenticate
	buffer: [u8;16],
	// this buffer lenght stores the number of bytes currenlt buffered
	buffer_len:usize,
}

	
