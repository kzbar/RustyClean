//! Safe `sysctlbyname(3)` wrappers.

use std::ffi::CString;
use std::io;

fn c_name(name: &str) -> io::Result<CString> {
    CString::new(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in sysctl name"))
}

/// Reads an integer sysctl (accepts both 32- and 64-bit values).
pub fn int(name: &str) -> io::Result<i64> {
    let cname = c_name(name)?;
    let mut buf = [0u8; 8];
    let mut len = buf.len();
    // SAFETY: `cname` is a valid NUL-terminated string; `buf`/`len` describe a writable
    // 8-byte buffer that outlives the call; no new value is written (null, 0).
    let rc = unsafe {
        libc::sysctlbyname(
            cname.as_ptr(),
            buf.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    match len {
        4 => Ok(i64::from(i32::from_ne_bytes([
            buf[0], buf[1], buf[2], buf[3],
        ]))),
        8 => Ok(i64::from_ne_bytes(buf)),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("sysctl {name}: unexpected integer size {other}"),
        )),
    }
}

/// Reads a string sysctl (e.g. `kern.osproductversion`).
pub fn string(name: &str) -> io::Result<String> {
    let cname = c_name(name)?;
    let mut len: usize = 0;
    // SAFETY: size query — a null output buffer with a valid `len` pointer is allowed.
    let rc = unsafe {
        libc::sysctlbyname(
            cname.as_ptr(),
            std::ptr::null_mut(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut buf = vec![0u8; len];
    // SAFETY: `buf` is a writable allocation of exactly `len` bytes that outlives the call.
    let rc = unsafe {
        libc::sysctlbyname(
            cname.as_ptr(),
            buf.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    buf.truncate(len);
    while buf.last() == Some(&0) {
        buf.pop();
    }
    String::from_utf8(buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Like [`int`], but maps "no such sysctl" (`ENOENT`) to `None`.
pub fn int_opt(name: &str) -> io::Result<Option<i64>> {
    match int(name) {
        Ok(v) => Ok(Some(v)),
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(None),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_known_sysctls() {
        assert!(int("hw.ncpu").unwrap() >= 1);
        assert!(int("hw.memsize").unwrap() > 0);
        let ver = string("kern.osproductversion").unwrap();
        assert!(ver.split('.').next().unwrap().parse::<u32>().unwrap() >= 13);
    }

    #[test]
    fn missing_sysctl_is_none() {
        assert_eq!(int_opt("rustyclean.does.not.exist").unwrap(), None);
        assert!(int("bad\0name").is_err());
    }
}
