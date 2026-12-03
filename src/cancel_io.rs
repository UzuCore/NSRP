//! Cooperative cancellation between I/O calls, including short reads and
//! writes. A single blocking OS call cannot be interrupted by this wrapper.
use std::{
    io::{self, Read, Seek, SeekFrom, Write},
    sync::atomic::{AtomicBool, Ordering},
};

pub(crate) fn check(cancel: &AtomicBool) -> io::Result<()> {
    if cancel.load(Ordering::Relaxed) {
        // Interrupted would be automatically retried by read_exact/write_all.
        Err(io::Error::other("operation cancelled"))
    } else {
        Ok(())
    }
}

pub(crate) struct CancelIo<'a, T> {
    inner: T,
    cancel: &'a AtomicBool,
}

impl<'a, T> CancelIo<'a, T> {
    pub(crate) fn new(inner: T, cancel: &'a AtomicBool) -> Self {
        Self { inner, cancel }
    }

    #[cfg(test)]
    pub(crate) fn get_ref(&self) -> &T {
        &self.inner
    }
}

impl<T: Read> Read for CancelIo<'_, T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        check(self.cancel)?;
        let result = self.inner.read(buf);
        check(self.cancel)?;
        result
    }
}

impl<T: Write> Write for CancelIo<'_, T> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        check(self.cancel)?;
        let result = self.inner.write(buf);
        check(self.cancel)?;
        result
    }

    fn flush(&mut self) -> io::Result<()> {
        check(self.cancel)?;
        let result = self.inner.flush();
        check(self.cancel)?;
        result
    }
}

impl<T: Seek> Seek for CancelIo<'_, T> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        check(self.cancel)?;
        let result = self.inner.seek(pos);
        check(self.cancel)?;
        result
    }

    fn stream_position(&mut self) -> io::Result<u64> {
        check(self.cancel)?;
        let result = self.inner.stream_position();
        check(self.cancel)?;
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_and_interrupted_io_never_retries_after_cancel() {
        struct Stop<'a> {
            cancel: &'a AtomicBool,
            calls: usize,
            interrupted: bool,
        }
        impl Stop<'_> {
            fn once(&mut self) -> io::Result<usize> {
                self.calls += 1;
                self.cancel.store(true, Ordering::Relaxed);
                if self.interrupted {
                    Err(io::ErrorKind::Interrupted.into())
                } else {
                    Ok(1)
                }
            }
        }
        impl Read for Stop<'_> {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                self.once()
            }
        }
        impl Write for Stop<'_> {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                self.once()
            }
            fn flush(&mut self) -> io::Result<()> {
                self.once().map(|_| ())
            }
        }
        impl Seek for Stop<'_> {
            fn seek(&mut self, _: SeekFrom) -> io::Result<u64> {
                self.once().map(|n| n as u64)
            }
        }
        for interrupted in [false, true] {
            let cancel = AtomicBool::new(false);
            let mut io = CancelIo::new(
                Stop {
                    cancel: &cancel,
                    calls: 0,
                    interrupted,
                },
                &cancel,
            );
            assert_eq!(
                io.read_exact(&mut [0; 8]).unwrap_err().kind(),
                io::ErrorKind::Other
            );
            assert_eq!(io.get_ref().calls, 1);
            cancel.store(false, Ordering::Relaxed);
            assert_eq!(
                io.write_all(&[0; 8]).unwrap_err().kind(),
                io::ErrorKind::Other
            );
            assert_eq!(io.get_ref().calls, 2);
            cancel.store(false, Ordering::Relaxed);
            assert!(io.seek(SeekFrom::Start(0)).is_err());
            assert_eq!(io.get_ref().calls, 3);
            cancel.store(false, Ordering::Relaxed);
            assert!(io.flush().is_err());
            assert_eq!(io.get_ref().calls, 4);
        }
    }
}
