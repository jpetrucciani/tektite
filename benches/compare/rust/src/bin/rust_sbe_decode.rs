use memmap2::Mmap;
use rayon::prelude::*;
use std::fs::File;
use std::time::Instant;

const FRAME_SIZE: usize = 32;
const NUM_SYMBOLS: usize = 64;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let path = &args[1];
    let t0 = Instant::now();
    let f = File::open(path).expect("open");
    let mm = unsafe { Mmap::map(&f).expect("mmap") };
    let n = mm.len() / FRAME_SIZE;
    let valid = &mm[..n * FRAME_SIZE];
    let (total_qty, checksum) = valid
        .par_chunks(65_536 * FRAME_SIZE)
        .map(|chunk| {
            let mut q_arr = [0u64; NUM_SYMBOLS];
            let mut n_arr = [0i64; NUM_SYMBOLS];
            for fr in chunk.chunks_exact(FRAME_SIZE) {
                if u16::from_le_bytes([fr[2], fr[3]]) == 101 {
                    let sym = (u32::from_le_bytes([fr[16], fr[17], fr[18], fr[19]]) as usize) & 63;
                    let qty = u32::from_le_bytes([fr[20], fr[21], fr[22], fr[23]]) as u64;
                    let px = i64::from_le_bytes([
                        fr[24], fr[25], fr[26], fr[27], fr[28], fr[29], fr[30], fr[31],
                    ]);
                    q_arr[sym] += qty;
                    n_arr[sym] = n_arr[sym].wrapping_add(px.wrapping_mul(qty as i64));
                }
            }
            (
                q_arr.iter().sum::<u64>(),
                n_arr.iter().fold(0i64, |a, &b| a.wrapping_add(b)),
            )
        })
        .reduce(|| (0u64, 0i64), |a, b| (a.0 + b.0, a.1.wrapping_add(b.1)));
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    println!("{{\"frames_decoded\":{n},\"total_qty\":{total_qty},\"checksum\":{checksum},\"elapsed_ms\":{ms:.2}}}");
}
