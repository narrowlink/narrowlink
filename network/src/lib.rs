pub use async_tools::{AsyncToStream, StreamToAsync};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, aead::Aead};
use chunkio::ChunkIO;
use std::{io, pin::Pin, task::Poll};
mod async_tools;
pub mod error;
pub mod event;
pub mod p2p;
pub mod transport;
pub mod ws;
use error::NetworkError;
use futures_util::{Sink, SinkExt, Stream, StreamExt};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

pub trait AsyncSocket: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T> AsyncSocket for T where T: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

pub trait UniversalStream<S, E>:
    Stream<Item = Result<S, E>> + Sink<S, Error = E> + Unpin + Send + 'static
{
}
impl<S, E, T> UniversalStream<S, E> for T where
    T: Stream<Item = Result<S, E>> + Sink<S, Error = E> + Unpin + Send + 'static
{
}

pub async fn stream_forward(
    left: impl UniversalStream<Vec<u8>, NetworkError>,
    right: impl UniversalStream<Vec<u8>, NetworkError>,
) -> Result<(), NetworkError> {
    let (mut left_tx, mut left_rx) = left.split();
    let (mut right_tx, mut right_rx) = right.split();

    loop {
        tokio::select! {
            res = left_rx.next() => {
                match res{
                    Some(v)=>right_tx.send(v?).await?,
                    None=>{
                        let _ = left_tx.close().await;
                        let _ = right_tx.close().await;
                        return Ok(())
                    }
                };
            },
            res = right_rx.next() => {
                match res{
                    Some(v)=>left_tx.send(v?).await?,
                    None=>{
                        let _ = left_tx.close().await;
                        let _ = right_tx.close().await;
                        return Ok(())
                    }
                };
            },
        }
    }
}

pub async fn async_forward(
    left: impl AsyncSocket,
    right: impl AsyncSocket,
) -> Result<(), NetworkError> {
    let (mut left_rx, mut left_tx) = tokio::io::split(left);
    let (mut right_rx, mut right_tx) = tokio::io::split(right);
    loop {
        tokio::select! {
            res = tokio::io::copy(&mut left_rx, &mut right_tx) => {
                if res? == 0 {
                    let _ = left_tx.shutdown().await;
                    let _ = right_tx.shutdown().await;
                    return Ok(())
                }
            },
            res = tokio::io::copy(&mut right_rx, &mut left_tx) => {
                if res? == 0 {
                    let _ = left_tx.shutdown().await;
                    let _ = right_tx.shutdown().await;
                    return Ok(())
                }
            },
        }
    }
}

fn next_nonce(base: &[u8; 24], counter: &mut u64) -> io::Result<[u8; 24]> {
    if *counter == u64::MAX {
        return Err(io::Error::other("nonce counter exhausted"));
    }
    let mut nonce = *base;
    for (b, c) in nonce[16..24].iter_mut().zip(counter.to_le_bytes()) {
        *b ^= c;
    }
    *counter += 1;
    Ok(nonce)
}

pub struct AsyncSocketCrypt {
    inner: ChunkIO<Box<dyn AsyncSocket>>,
    cipher: XChaCha20Poly1305,
    read_nonce: [u8; 24],
    write_nonce: [u8; 24],
    read_counter: u64,
    write_counter: u64,
    read_buf: Vec<u8>,
    read_pos: usize,
}

impl AsyncSocketCrypt {
    pub async fn new(
        key: [u8; 32],
        nonce: [u8; 24],
        is_client: bool,
        inner: Box<dyn AsyncSocket>,
    ) -> Self {
        let mut alt_nonce = nonce;
        alt_nonce[0] ^= 0x80;
        let (write_nonce, read_nonce) = if is_client {
            (nonce, alt_nonce)
        } else {
            (alt_nonce, nonce)
        };
        Self {
            inner: ChunkIO::new(inner),
            cipher: XChaCha20Poly1305::new(&key.into()),
            read_nonce,
            write_nonce,
            read_counter: 0,
            write_counter: 0,
            read_buf: Vec::new(),
            read_pos: 0,
        }
    }
}

impl Stream for AsyncSocketCrypt {
    type Item = Result<Vec<u8>, std::io::Error>;

    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        match self
            .inner
            .poll_next_unpin(cx)
            .map_err(|e| std::io::Error::other(e.to_string()))?
        {
            Poll::Ready(Some(chunk)) => {
                let this = &mut *self;
                let nonce = next_nonce(&this.read_nonce, &mut this.read_counter)?;
                Poll::Ready(Some(
                    this.cipher
                        .decrypt(&nonce.into(), chunk.as_ref())
                        .map_err(|e| std::io::Error::other(e.to_string())),
                ))
            }
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(None),
        }
    }
}
impl Sink<Vec<u8>> for AsyncSocketCrypt {
    type Error = std::io::Error;

    fn poll_ready(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        self.inner
            .poll_ready_unpin(cx)
            .map_err(|e| io::Error::other(e.to_string()))
    }

    fn start_send(mut self: Pin<&mut Self>, item: Vec<u8>) -> Result<(), Self::Error> {
        let this = &mut *self;
        let nonce = next_nonce(&this.write_nonce, &mut this.write_counter)?;
        let buf = this
            .cipher
            .encrypt(&nonce.into(), item.as_ref())
            .map_err(|e| io::Error::other(e.to_string()))?;
        this.inner
            .start_send_unpin(buf)
            .map_err(|e| io::Error::other(e.to_string()))
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        self.inner
            .poll_flush_unpin(cx)
            .map_err(|e| io::Error::other(e.to_string()))
    }

    fn poll_close(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        self.inner
            .poll_close_unpin(cx)
            .map_err(|e| io::Error::other(e.to_string()))
    }
}

impl AsyncRead for AsyncSocketCrypt {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        loop {
            if self.read_pos < self.read_buf.len() {
                let to_copy = (self.read_buf.len() - self.read_pos).min(buf.remaining());
                buf.put_slice(&self.read_buf[self.read_pos..self.read_pos + to_copy]);
                self.read_pos += to_copy;
                if self.read_pos == self.read_buf.len() {
                    self.read_buf.clear();
                    self.read_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }

            match self.as_mut().poll_next(cx) {
                Poll::Ready(Some(Ok(item))) => {
                    if !item.is_empty() {
                        self.read_buf = item;
                        self.read_pos = 0;
                    }
                }
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(e)),
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for AsyncSocketCrypt {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, std::io::Error>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match self.as_mut().poll_ready(cx) {
            Poll::Ready(Ok(())) => match self.start_send_unpin(buf.to_vec()) {
                Ok(()) => Poll::Ready(Ok(buf.len())),
                Err(e) => Poll::Ready(Err(e)),
            },
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        <dyn Sink<Vec<u8>, Error = std::io::Error>>::poll_flush(self, cx)
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        self.poll_close(cx)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    async fn read_available(io: &mut tokio::io::DuplexStream) -> Vec<u8> {
        let mut buf = vec![0u8; 4096];
        let n = io.read(&mut buf).await.unwrap();
        buf.truncate(n);
        buf
    }

    #[tokio::test]
    async fn e2ee_roundtrip_wire_confidentiality_and_unique_nonces() {
        let (key, nonce) = ([0x42u8; 32], [0x24u8; 24]);
        let (c_io, mut c_wire) = tokio::io::duplex(4096);
        let (a_io, mut a_wire) = tokio::io::duplex(4096);
        let mut client = AsyncSocketCrypt::new(key, nonce, true, Box::new(c_io)).await;
        let mut agent = AsyncSocketCrypt::new(key, nonce, false, Box::new(a_io)).await;

        let msg = b"GET /secret HTTP/1.1\r\nAuthorization: Bearer LAB-TOKEN-4242\r\n\r\n";

        client.write_all(msg).await.unwrap();
        AsyncWriteExt::flush(&mut client).await.unwrap();
        let frame1 = read_available(&mut c_wire).await;

        client.write_all(msg).await.unwrap();
        AsyncWriteExt::flush(&mut client).await.unwrap();
        let frame2 = read_available(&mut c_wire).await;

        assert!(!frame1.windows(14).any(|w| w == b"LAB-TOKEN-4242"));
        assert!(!frame1.windows(11).any(|w| w == b"GET /secret"));
        assert!(frame1.len() >= msg.len() + 16 && frame1.len() < msg.len() + 32);
        assert_ne!(frame1, frame2);

        agent.write_all(msg).await.unwrap();
        AsyncWriteExt::flush(&mut agent).await.unwrap();
        let a_frame1 = read_available(&mut a_wire).await;
        assert_ne!(a_frame1, frame1);

        a_wire.write_all(&frame1).await.unwrap();
        a_wire.write_all(&frame2).await.unwrap();
        c_wire.write_all(&a_frame1).await.unwrap();

        let mut received = Vec::new();
        let mut small = [0u8; 7];
        while received.len() < msg.len() * 2 {
            let n = agent.read(&mut small).await.unwrap();
            assert!(n > 0);
            received.extend_from_slice(&small[..n]);
        }
        assert_eq!(&received[..msg.len()], msg);
        assert_eq!(&received[msg.len()..], msg);

        let mut c_received = vec![0u8; msg.len()];
        client.read_exact(&mut c_received).await.unwrap();
        assert_eq!(c_received, msg);
    }

    #[tokio::test]
    async fn e2ee_rejects_tampering_reordering_and_reflection() {
        let (key, nonce) = ([0x33u8; 32], [0x44u8; 24]);
        let (c_io, mut c_wire) = tokio::io::duplex(4096);
        let mut client = AsyncSocketCrypt::new(key, nonce, true, Box::new(c_io)).await;

        client.write_all(b"first").await.unwrap();
        AsyncWriteExt::flush(&mut client).await.unwrap();
        let f1 = read_available(&mut c_wire).await;

        client.write_all(b"second").await.unwrap();
        AsyncWriteExt::flush(&mut client).await.unwrap();
        let f2 = read_available(&mut c_wire).await;

        // Tampered tag
        let mut tampered = f1.clone();
        *tampered.last_mut().unwrap() ^= 1;
        let (io, mut wire) = tokio::io::duplex(4096);
        let mut a = AsyncSocketCrypt::new(key, nonce, false, Box::new(io)).await;
        wire.write_all(&tampered).await.unwrap();
        assert!(a.read(&mut [0u8; 32]).await.is_err());

        // Reordered records
        let (io, mut wire) = tokio::io::duplex(4096);
        let mut a = AsyncSocketCrypt::new(key, nonce, false, Box::new(io)).await;
        wire.write_all(&f2).await.unwrap();
        wire.write_all(&f1).await.unwrap();
        assert!(a.read(&mut [0u8; 32]).await.is_err());

        // Reflected client->agent record back to client
        let (io, mut wire) = tokio::io::duplex(4096);
        let mut c = AsyncSocketCrypt::new(key, nonce, true, Box::new(io)).await;
        wire.write_all(&f1).await.unwrap();
        assert!(c.read(&mut [0u8; 32]).await.is_err());
    }
}
