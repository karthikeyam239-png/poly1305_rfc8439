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

	
	/// Processes a single 16-byte block ( streamed final block)
	/// 'hibit' is '1 << 24' (2^128 for full 16-byte blocks, or '0' for the final partial block
	/// where the '0x01' padding type has already been placed into 'block[len]'
	fn process_block(&mut self,block:&[u8;16],hibit:u32) {
		let t0 = u32::from_le_bytes([block[0],block[1],block[2],block[3]]);
		let t1 = u32::from_le_bytes([block[4],block[5],block[6],block[7]]);
		let t2 = u32::from_le_bytes([block[8],block[9],block[10],block[11]]);
		let t3 = u32::from_le_bytes([block[12],block[13],block[14],block[15]]);
		
		// now assign to accumulators 
		let h0 = (self.h[0] + (t0 & 0x03ff_ffff) as u64;
		let h1 = (self.h[1] + (((t0 >> 26) | (t1 << 6)) & 0x03ff_ffff)) as u64;
		let h2 = (self.h[2] + (((t1 >> 20) | (t2 << 12)) & 0x03ff_ffff)) as u64;
		let h3 = (self.h[3] + (((t2 >> 14) | (t3 << 18)) & 0x03ff_ffff)) as u64;
		let h4 = (self.h[4] + ((t3 >> 8) | hibit)) as u64;
		
		let r0 = self.r[0] as u64;
		let r1 = self.r[1] as u64;
		let r2 = self.r[2] as u64;
		let r3 = self.r[3] as u64;
		let r4 = self.r[4] as u64;
		
		let s1 = self.r5[0] as u64;
		let s2 = self.r5[1] as u64;
		let s3 = self.r5[2] as u64;
		let s4 = self.r5[3] as u64;
		
		// Schoolbook Polynomial multiplication 	
		// mod (2^130 - 5) in u64 without overflow
		let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
		let mut  d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
	   	let mut  d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
	   	let mut  d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
	   	let mut  d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;
	
		// now doing carry propagation across 26-bit limbs
		let mut c:u64;
		c = d0 >> 26;
		let mut out0 = (d0 as u32) & 0x03ff_ffff;
				
		// now append c to d1
		d1 += c;
		c = d1 >> 26;
		let mut out1 = (d1 as u32) & 0x03ff_fffff;
		// now appedn to d2
		d2 += c;
		c = d2 >> 26;
		let mut out2 = ((d2 as u32) & 0x03ff_ffff;
		// noe append to d3
		d3 += c;
		c = d3 >> 26;
		let out3 = ((d3 as u32) & 0x03ff_ffff;
		d4 += c;
		c = d4 >> 26;
		let out4 = ((d4 as u32) & 0x03ff_ffff;
		
		// Wrap top carry aorund
		out0 += (c as u32) * 5;
		out1 += out0 >> 26;
		out0 &= 0x03ff_ffff;
		
		self.h = [out0,out1,out2,out3,out4];

	}
	// Streams choosen length mesaages bytes to the poly1306=5 state.
	pub fn update(&mut self,mut data: &[u8]) {
		// Fill existing partial buffer first 
		if self.buffer_len > 0 {
			let needed = 16 - self.buffer_len;
			if data.len() < needed {
				self.buffer[self.buffer_len..self.buffer_len + data.len()].copy_from_slice(data);
				self.buffer_len += data.len();
				return;
			}
			self.buffer[self.buffer_len..16].copy_from_slice(&data[..needed]);
			// now apped as fullblock
			let full_block = self.buffer;
			// now pass it to the process funciton 
			self.process_block(&full_block,1 << 24);
			self.buffer_len = 0;
			data = &data[needed..];
		}
		
		// process all complete 16 byte chunks directly 
		while data.len() >= 16 {
			let mut block = [0u8;16];
			block.copy_from_slice(&data[..16]);
			self.process_block(&block,1 << 24);
			data = &data[16..];
		}
		
		// Store remianing trailing bytes ( < 16)
		if !data.is_empty() {
			self.buffer[..data.len()].copy_from_slice(data);
			self.buffer_len = data.len();
		}
	}
	/// Consumes the State and produces the final 16 byte authentication tag.
	pub fn finalize(mut self) -> [u8;16] {
		// Process any remaining partial block with a '0x01' byte immediately after data
		if self.buffer_len > 0 {
			let mut last_block = [0u8;16];
			last_block[..self.buffer_len].copy_from_slice(&self.buffer[..self.buffer_len]);
			last_block[self.buffer_len] = 0x01;
			self.process_block(&last_block,0);
			volatile_zeroize_bytes(&mut last_block);
		}
		
		// Full carry propagation across all 5 limbs 
		let mut h0 = self.h[0];
		let mut h1 = self.h[1];
		let mut h2 = self.h[2];
		let mut h3 = self.h[3];
		let mut h4 = self.h[4];
		
		// 26 limbs
		let mut c = h1 >> 26;
		h1 &= 0x03ff_ffff;
		h2 += c;
		c = h2 >> 26;
		h2 &= 0x03ff_ffff;
		h3 += c;
		c = h3 >> 26;
		h3 &= 0x03ff_ffff;
		h4 += c;
		c h4 >> 26;
		h4 &= 0x03ff_ffff;
		h0 += c * 5;
		c = h0 >> 26;
		h0 &= 0x03ff_ffff;
		h1 += c;
		

		/// Constant-time conditional subtraction of p = 2 ^ 130 - 5
		// Compute g = h + 5 - 2^130; if g >= 2^130 (carry bit set),select g instead of h.
		let mut g0 = h0.wrapping_add(5);
		c = g0 >> 26;
		g0 &= 0x03ff_ffff;
		let mut g1 = h1.wrapping_add(c);
		c = g1 >> 26;
		g1 &= 0x03ff_ffff;
		let mut g2 = h2.wrapping_add(c);
		c = g2 >> 26;
		g2 &= 0x03ff_ffff;
		let mut g3 = h3.wrapping_add(c);
		c = g3 >> 26;
		g3 &= 0x03ff_ffff;
		let mut g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);
		
		// if 'h >= 2^130 - 5 ' ,bit 31 of 'g4' is 0 -> mask = 0XFFFF_FFFF;otherwise 0X0000_0000
		let mask = (g4 >> 31).wrapping_sub(1);
		g0 &= mask;
		g1 &= mask;
		g2 &= mask;
		g3 &= mask;
		g4 &= mask;
		// now inv_mask
		let inv_mask = !mask;
		h0 = (h0 & inv_mask) | g0;
		h1 = (h1 & inv_mask) | g1;
		h2 = (h2 & inv_mask) | g2;
		h3 = (h3 & inv_mask) | g3;
		h4 = (h4 & inv_mask) | g4;
		// reassmble the lower 128 bits of 'h' into four 32-bit words
		let f0 = (h0 | (h1 << 26)) as u64;
		let f1 = ((h1 >> 6) | (h2 << 20)) as u64;
		let f2 = ((h2 >> 12) | (h3 << 14)) as u64;
		let f3 = ((h3 >> 18) | (h4 << 8)) as u64;
		
		// compute tag = ( h + s) mode 2^128
		let mut t0 = f0 + (self.s[0] as u64);
		let mut t1 = f1 + (self.s[1] as u64) + (t0 >> 32);
		let mut t2 = f2 + (self.s[2] as u64) + (t1 >> 32);
		let mut t3 = f3 + (self.s[3] as u64) + (t2 >> 32);
		
		t0 &= 0xffff_ffff;
		t1 &= 0xffff_ffff;
		t2 &= 0xffff_ffff;
		t3 &= 0xffff_ffff;
		
		// now the acutal tag assinging
		let mut tag = [0u8;16];
		tag[0..4].copy_from_slice(&(t0 as u32).to_le_bytes());
		tag[4..8].copy_from_slice(&(t1 as u32).to_le_bytes());
		tag[8..12].copy_from_slice(&(t2 as u32).to_le_bytes());
		tag[12..16].copy_from_slice(&(t3 as u32).to_le_bytes());
		
		// now return tag
		tag
		// nwo ehre self is dropped and aslo fileds r,r5,s,h .... are zeroized.
	}
	// one-shot conveinance functoin to compute a 16-byte poly1305 tag
	pub fn mac(key:&[u8;32],message:&[u8]) -> [u8;16] {
		let mut poly = Self::new(key);
		poly.update(message);
		poly.finalize()
	}

				


}
fn main() {
	/// official RFC 8439 SECTION 2.5.2 Test Vector
	let rfc_one_time_key: [u8;32] = [
		0x85,0xd6,0xbe,0x78,0x57,0x55,0x6d,0x33,
		0x7f,0x44,0x52,0xfe,0x42,0xd5,0x06,0xa8,
		0x01,0x03,0x80,0x8a,0xfb,0x0d,0xb2,0xfd,
		0x4a,0xbf,0xf6,0xaf,0x41,0x49,0xf5,0x1b,
		];
	let message = b"This is me and it's me only";
	let expected_tag: [u8;16] = [
		0xa8,0x06,0x1d,0xc1,0x30,0x51,0x36,0xc6,
		0xc2,0x2b,0x8b,0xaf,0x0c,0x01,0x27,0xa9,
		];
	// 1. Oneshot MAC calculation
	let computed_tag = Poly1305::mac(&rfc_one_time_key);
	assert!(constant_time_eq_16(&computed_tag,&expected_tag);
	println!("RFC 8439 SECTION 2.5.2 ONE-SHOT TAG:{:02x?}",computed_tag);
	//s. Streaming chunked MAC calcualitn(verifies partial block buffering)
	let mut streaming_poly = Poly1305::new(&rfc_one_time_key);
	streaming_poly.update(&message[..7]);
	streaming_poly.update(&message[7..23]);
	streaming_poly.update(&message[23..]);
	let streamed_tag = streaming_poly.finalize();
	assert!(constant_time_eq_16(&streamed_tag,&expected_tag));
	println!("RFC 8439 SECTION 2.5.2 Streamed tag::Passed");
}


	
