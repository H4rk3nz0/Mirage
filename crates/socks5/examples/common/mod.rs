//! Shared verified copy and runner acknowledgement for both measurement modes.

use std::io::{self, BufRead, Read};
use std::sync::mpsc;
use std::time::Duration;

use mirage_socks5::copy_bidirectional_idle;
use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};

// A short copy can finish within one Windows CPU-accounting tick. Keep
// enough work per sample without increasing the in-flight buffer size.
pub(crate) const PAYLOAD: usize = 2 * 1024 * 1024 * 1024;
const BLOCK: usize = 16 * 1024;
pub(crate) const WATCHDOG: Duration = Duration::from_secs(30);

// Each binary supplies its own statically dispatched observations. Only
// the allocation example links an instrumented global allocator.
pub(crate) async fn trial<S, F, C>(
    begin: impl FnOnce() -> S,
    first_byte: impl FnOnce(&S) -> F,
    finish: impl FnOnce(&S) -> C,
) -> io::Result<(usize, F, C)> {
    let (mut source, left) = duplex(BLOCK);
    let (right, mut sink) = duplex(BLOCK);
    sink.shutdown().await?; // No return traffic.

    // Stamp each block to distinguish reordering or repetition. Keep the
    // working set bounded and prepare the shared pattern before measurement.
    let mut block: Vec<_> = (0..BLOCK).map(|i| i as u8).collect();
    let mut expected = block.clone();
    let mut received = vec![0; BLOCK];
    let measurement = begin();
    let send = async {
        for index in 0..PAYLOAD / BLOCK {
            block[..8].copy_from_slice(&(index as u64).to_le_bytes());
            source.write_all(&block).await?;
        }
        source.shutdown().await
    };
    let receive = async {
        let mut delivered = sink.read_exact(&mut received[..1]).await?;
        let first = first_byte(&measurement);
        for index in 0..PAYLOAD / BLOCK {
            let offset = delivered % BLOCK;
            delivered += sink.read_exact(&mut received[offset..]).await?;
            expected[..8].copy_from_slice(&(index as u64).to_le_bytes());
            if received != expected {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "payload mismatch",
                ));
            }
        }
        if sink.read(&mut [0]).await? != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected trailing data",
            ));
        }
        Ok((delivered, first))
    };
    let copy = copy_bidirectional_idle(left, right, WATCHDOG);
    let ((), counts, (delivered, first)) = tokio::try_join!(send, copy, receive)?;
    let completion = finish(&measurement);
    if delivered != PAYLOAD || counts != (PAYLOAD as u64, 0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "copy count mismatch",
        ));
    }
    Ok((delivered, first, completion))
}

// Let the runner sample the live process. A detached reader avoids blocking
// Tokio's runtime shutdown indefinitely if the parent never acknowledges.
pub(crate) fn wait_for_ack() -> io::Result<()> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let result = io::stdin().lock().take(2).read_line(&mut line);
        let _ = tx.send(result.map(|_| line));
    });
    let ack = rx
        .recv_timeout(Duration::from_secs(10))
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "acknowledgement timeout"))??;
    match ack.as_str() {
        "" | "\n" | "\r\n" => Ok(()),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a newline",
        )),
    }
}
