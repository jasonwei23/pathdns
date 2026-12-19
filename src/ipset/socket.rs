//! Raw netlink socket: open, send, and receive helpers.
//!
//! `recv_batch` drains several datagrams per `recvmmsg` syscall and
//! `for_each_entry` exposes their nlmsg entries without copying; `recv_for_seq_with`
//! uses the same path for one-shot metadata queries. Stale responses from prior
//! timed-out operations are ignored. Receive-queue overflow (`ENOBUFS`) and
//! `NLMSG_OVERRUN` are surfaced as errors rather than allowed to look like
//! absent elements.
//!
//! This module parses untrusted kernel netlink bytes on a worker thread; with
//! `panic = "abort"` any panic here would take down the whole process, so new
//! `unwrap()` calls are flagged by Clippy.
#![warn(clippy::unwrap_used)]

use crate::sys;
use anyhow::{anyhow, Context, Result};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};

const NETLINK_NETFILTER: i32 = 12;
const NLMSG_OVERRUN: u16 = 0x4;
/// Request a larger kernel receive queue for multi-element GETSETELEM replies.
/// The kernel may clamp this to `net.core.rmem_max`.
const RECV_QUEUE_BYTES: i32 = 1 << 20;
/// Netlink replies can arrive as one small datagram per found element; drain
/// several per `recvmmsg` syscall while keeping per-socket memory bounded.
/// A multi-element GETSETELEM reply is at most `MAX_TEST_IPS_PER_MESSAGE`
/// elements; 32 KiB covers that worst case while keeping the per-socket
/// receive arena much smaller than the kernel queue budget.
const RECV_BATCH_CAPACITY: usize = 8;
const RECV_SLOT_BYTES: usize = 32 * 1024;
/// Bound the reply-producing batch size from the socket's actual receive queue.
/// Each kernel netlink reply costs roughly one skb (about 1 KiB); a conservative
/// divisor leaves headroom for kernel bookkeeping and echoed error replies.
const MIN_BATCH_REPLIES: usize = 64;
const MAX_BATCH_REPLIES: usize = 256;

#[derive(Debug)]
pub(super) struct NetlinkSocket {
    fd: OwnedFd,
    seq: u32,
    recv_batch: sys::RecvMmsgBatch,
    max_batch_replies: usize,
}

/// A borrowed nlmsg entry extracted from a received datagram.
pub(super) struct RecvEntry<'a> {
    pub(super) msg_type: u16,
    pub(super) seq: u32,
    /// Full message bytes including the 16-byte nlmsghdr.
    pub(super) data: &'a [u8],
}

impl NetlinkSocket {
    /// Open a netfilter netlink socket with a 50 ms receive timeout.
    /// The timeout bounds blocking metadata and membership receives; immediate
    /// probes use MSG_DONTWAIT. IP adds are fire-and-forget and never receive.
    pub(super) fn open() -> Result<Self> {
        let fd = sys::socket(libc::AF_NETLINK, libc::SOCK_RAW, NETLINK_NETFILTER)
            .context("failed to open netfilter netlink socket")?;

        sys::set_receive_timeout(fd.as_raw_fd(), std::time::Duration::from_millis(50))
            .context("failed to set netlink receive timeout")?;
        sys::set_socket_i32(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            RECV_QUEUE_BYTES,
        )
        .context("failed to set netlink receive queue size")?;
        let actual_recv_queue =
            sys::get_socket_i32(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVBUF)
                .map(|bytes| bytes.max(0) as usize)
                .unwrap_or(RECV_QUEUE_BYTES as usize);
        let max_batch_replies =
            (actual_recv_queue / 2048).clamp(MIN_BATCH_REPLIES, MAX_BATCH_REPLIES);

        // Bind so the kernel assigns a port ID (nl_pid).
        sys::bind_netlink(fd.as_raw_fd()).context("failed to bind netlink socket")?;

        Ok(Self {
            fd,
            seq: 1,
            recv_batch: sys::RecvMmsgBatch::new(RECV_BATCH_CAPACITY, RECV_SLOT_BYTES),
            max_batch_replies,
        })
    }

    pub(super) fn max_batch_replies(&self) -> usize {
        self.max_batch_replies
    }

    /// Allocate the next sequence number. Never returns 0.
    pub(super) fn alloc_seq(&mut self) -> u32 {
        self.alloc_seq_range(1)
    }

    /// Allocate `count` consecutive non-zero sequence numbers and return the
    /// first. A run that would cross the `u32` wrap restarts at 1 so the whole
    /// run stays contiguous and never includes 0.
    pub(super) fn alloc_seq_range(&mut self, count: u32) -> u32 {
        alloc_seq_range(&mut self.seq, count)
    }

    pub(super) fn send_raw(&self, buf: &[u8]) -> Result<()> {
        self.send_with_flags(buf, 0)
    }

    pub(super) fn send_with_flags(&self, buf: &[u8], flags: i32) -> Result<()> {
        let sent =
            sys::send(self.fd.as_raw_fd(), buf, flags).context("failed to send netlink request")?;
        if sent != buf.len() {
            return Err(anyhow!("short netlink send: {sent} != {}", buf.len()));
        }
        Ok(())
    }

    /// Receive up to `RECV_BATCH_CAPACITY` datagrams in one syscall.
    ///
    /// `flags == 0` blocks for the first datagram (bounded by the socket
    /// receive timeout) and then drains whatever else is immediately queued;
    /// `MSG_DONTWAIT` probes immediately. Per-datagram nlmsg entries are read
    /// through [`Self::for_each_entry`] without copying them out.
    pub(super) fn recv_batch(&mut self, flags: i32) -> io::Result<usize> {
        let recv_flags = if flags == 0 {
            libc::MSG_WAITFORONE
        } else {
            flags
        };
        match self
            .recv_batch
            .recv_with_flags(self.fd.as_raw_fd(), recv_flags)
        {
            Ok(n) => Ok(n),
            Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => {
                Err(io::Error::other("netlink receive queue overflow (ENOBUFS)"))
            }
            Err(e) => Err(e),
        }
    }

    /// Walk every nlmsg entry packed into batch slot `slot`.
    pub(super) fn for_each_entry(
        &self,
        slot: usize,
        mut visit: impl FnMut(RecvEntry<'_>),
    ) -> io::Result<()> {
        let Some(buf) = self.recv_batch.payload(slot) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated netlink datagram",
            ));
        };
        let mut pos = 0usize;
        while pos + 16 <= buf.len() {
            // The loop guard guarantees `buf[pos..pos + 16]` is in bounds, so every
            // fixed-offset read below is infallible — build the arrays by indexing
            // directly rather than via a fallible `try_into`.
            let msg_len =
                u32::from_ne_bytes([buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]]) as usize;
            if msg_len < 16 {
                break; // malformed entry
            }
            let msg_type = u16::from_ne_bytes([buf[pos + 4], buf[pos + 5]]);
            if msg_type == NLMSG_OVERRUN {
                return Err(io::Error::other(
                    "netlink receive queue overrun (NLMSG_OVERRUN)",
                ));
            }
            let msg_seq =
                u32::from_ne_bytes([buf[pos + 8], buf[pos + 9], buf[pos + 10], buf[pos + 11]]);

            let Some(data_end) = pos.checked_add(msg_len) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "netlink message length overflow",
                ));
            };
            if data_end > buf.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated netlink message",
                ));
            }

            visit(RecvEntry {
                msg_type,
                seq: msg_seq,
                data: &buf[pos..data_end],
            });

            // Skip to the next entry (4-byte aligned).
            let aligned = (msg_len + 3) & !3;
            pos = pos.saturating_add(aligned);
        }
        Ok(())
    }

    /// Receive messages until one whose `nlmsg_seq` matches `seq` is found and
    /// decode it in place. Messages with a non-matching seq are discarded (stale
    /// replies). The outer `io::Result` is the socket error (timeout/overflow);
    /// the inner result is the caller's decode result.
    pub(super) fn recv_for_seq_with<T>(
        &mut self,
        seq: u32,
        flags: i32,
        mut decode: impl FnMut(u16, &[u8]) -> Result<T>,
    ) -> io::Result<Result<T>> {
        loop {
            let count = self.recv_batch(flags)?;
            let mut found = None;
            for slot in 0..count {
                self.for_each_entry(slot, |entry| {
                    if entry.seq == seq && found.is_none() {
                        found = Some(decode(entry.msg_type, entry.data));
                    }
                })?;
                if let Some(result) = found.take() {
                    return Ok(result);
                }
            }
        }
    }

    /// Non-blocking drain of replies left behind after an early return on a hit.
    pub(super) fn drain_nonblocking(&mut self) {
        loop {
            match self.recv_batch(libc::MSG_DONTWAIT) {
                Ok(0) => break,
                Ok(_) => continue,
                Err(_) => break,
            }
        }
    }
}

fn alloc_seq_range(cursor: &mut u32, count: u32) -> u32 {
    if count == 0 {
        return *cursor;
    }
    let start = *cursor;
    let end = start as u64 + count as u64 - 1;
    let (start, next) = if end <= u32::MAX as u64 {
        (start, start as u64 + count as u64)
    } else {
        (1, 1 + count as u64)
    };
    *cursor = if next > u32::MAX as u64 {
        1
    } else {
        next as u32
    };
    start
}
