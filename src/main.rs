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
// now here use add drop function to remove things safely
impl Drop for Poly1305 {
	fn drop(&mut self) {
		volatile_zeroize_u32(&mut self.r);
		volatile_zeroize_u32(&mut self.r5);
		volatile_zeroize_u32(&mut self.s);
		volatile_zeroize_u32(&mut self.h);
		volatile_zeroize_bytes(&mut self.buffer);
	}
}


/// now we are creatng main things
impl Poly1305 {
	/// Initiailzes Poly1305 from a 32-byte one-time key;
	/// - 'key[0..16] : Clamped  mulitpiler 'r'
	/// - key[16..32] this will have Secret pad 's'
	/// function for creating new poly1305 by key
	pub fn new(key:&[u8;32]) -> Self {
		// now load 'r' as four littel-endian u32 words and apply RFC 8439 section 2.5 clamping
		let t0 = u32::from_le_bytes([key[0],key[1],key[2],[key[3]]) & 0x0fff_ffff;
		let t1 = u32::from_le_bytes([key[4],key[5],key[6],key[7]]) & 0x0fff_fffc;
		let t2 = u32::from_le_bytes([key[8],key[9],key[10],key[11]]) & 0x0fff_fffc;
		let t3 = u32::from_le_bytes([key[12],key[13],key[14],key[15]) & 0x0fff_fffc;
		
		// Split 128-bit channel 'r' inot five 26-bit limbs (5 * 26 = 130 bits)
		let r0 = t0 & 0x03ff_ffff;
		let r1 = ((t0 >> 26 ) | (t1 << 6)) & 0x03ff_ffff;
		let r2 = ((t1 >> 20) | (t2 << 12)) & 0x03ff_ffff;
		let r3 = ((t2 >> 14) | (t3 << 18)) & 0x03ff_ffff;
		let r4 = t3 >> 8;
		
		let r = [r0,r1,r2,r3,r4];
		let r5 = [r1 * 5,r2 * 5,r3 *5,r4 5];
		
		// now load 's' as four 32 bit little-endian words
		//they are unclamped
		let s = [
			u32::from_le_bytes([key[16],key[17],key[18],key[19]]),
			u32::from_le_bytes([key[20],key[21],key[22],key[23]]),
			u32::from_le_bytes([key[24],key[25],key[26],key[27]]),
			u32::from_le_bytes([key[28],key[29],key[30],key[31]]),
		];
		
		Self {
			r,
			r5,
			s,
			h:[0u32;5];
			buffer:[0u8;16],
			buffer_len:0,
		}
	}

	
}


	
