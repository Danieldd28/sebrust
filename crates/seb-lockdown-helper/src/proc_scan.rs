use std::collections::{HashMap, HashSet};
use std::ffi::CStr;
use std::io::Write;
use std::path::Path;

fn basename_lower(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let base = match trimmed.rfind('/') {
        Some(idx) => &trimmed[idx + 1..],
        None => trimmed,
    };
    base.to_ascii_lowercase()
}

fn is_wrapper_executable(exe_lower: &str) -> bool {
    exe_lower.starts_with("python")
        || exe_lower.starts_with("electron")
        || matches!(
            exe_lower,
            "sh" | "bash" | "dash" | "zsh" | "env" | "node" | "nodejs" | "gjs" | "flatpak-spawn"
        )
}

#[cfg(test)]
pub fn match_prohibited_name(
    prohibited: &HashSet<String>,
    exe_name: &str,
    comm_name: &str,
    cmdline_args: &[String],
) -> Option<String> {
    if !exe_name.is_empty() && prohibited.contains(exe_name) {
        return Some(exe_name.to_string());
    }
    if !comm_name.is_empty() {
        if prohibited.contains(comm_name) {
            return Some(comm_name.to_string());
        }
        if comm_name.len() == 15 {
            if let Some(full) = prohibited
                .iter()
                .find(|p| p.len() > 15 && p.starts_with(comm_name))
            {
                return Some(full.clone());
            }
        }
    }
    if let Some(arg0) = cmdline_args.first() {
        let b0 = basename_lower(arg0);
        if !b0.is_empty() && prohibited.contains(&b0) {
            return Some(b0);
        }
    }
    let check_wrapped = exe_name.is_empty()
        || is_wrapper_executable(exe_name)
        || is_wrapper_executable(comm_name);
    if check_wrapped {
        for arg in cmdline_args
            .iter()
            .skip(1)
            .filter(|a| !a.starts_with('-'))
            .take(4)
        {
            let b = basename_lower(arg);
            if !b.is_empty() && prohibited.contains(&b) {
                return Some(b);
            }
        }
    }
    None
}

#[inline]
fn build_proc_path(buf: &mut [u8; 64], pid: i64, suffix: &[u8]) -> *const libc::c_char {
    let mut cursor = std::io::Cursor::new(&mut buf[..]);
    let _ = write!(cursor, "/proc/{pid}/");
    let pos = cursor.position() as usize;
    let end = (pos + suffix.len()).min(63);
    buf[pos..end].copy_from_slice(&suffix[..end - pos]);
    buf[end] = 0;
    buf.as_ptr() as *const libc::c_char
}

#[inline]
fn read_small_file(path: *const libc::c_char, out: &mut [u8]) -> usize {
    let fd = unsafe { libc::open(path, libc::O_RDONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return 0;
    }
    let n = unsafe { libc::read(fd, out.as_mut_ptr() as *mut libc::c_void, out.len()) };
    unsafe { libc::close(fd) };
    if n > 0 { n as usize } else { 0 }
}

fn read_parent_pid(pid: i64) -> i64 {
    let mut path_buf = [0u8; 64];
    let path = build_proc_path(&mut path_buf, pid, b"stat");
    let mut buf = [0u8; 512];
    let n = read_small_file(path, &mut buf);
    if n == 0 {
        return 0;
    }
    let Ok(text) = std::str::from_utf8(&buf[..n]) else {
        return 0;
    };
    let Some(close_paren) = text.rfind(')') else {
        return 0;
    };
    let rest = text.get(close_paren + 2..).unwrap_or("");
    let mut fields = rest.split_whitespace();
    let _state = fields.next();
    fields
        .next()
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0)
}

fn is_descendant_of(pid: i64, ancestor: i64, cache: &mut HashMap<i64, i64>) -> bool {
    if ancestor <= 0 || pid <= 0 {
        return false;
    }
    let mut current = pid;
    for _ in 0..32 {
        if current <= 1 {
            break;
        }
        if current == ancestor {
            return true;
        }
        let parent = *cache
            .entry(current)
            .or_insert_with(|| read_parent_pid(current));
        if parent == current || parent <= 1 {
            break;
        }
        current = parent;
    }
    false
}

#[inline]
fn lowercase_slice_into<'a>(raw: &[u8], out: &'a mut [u8; 256]) -> &'a str {
    let len = raw.len().min(out.len());
    for i in 0..len {
        out[i] = raw[i].to_ascii_lowercase();
    }
    std::str::from_utf8(&out[..len]).unwrap_or("")
}

#[inline]
fn basename_bytes(raw: &[u8]) -> &[u8] {
    let mut start = 0usize;
    let mut end = raw.len();
    while start < end && raw[start].is_ascii_whitespace() {
        start += 1;
    }
    while end > start && raw[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    let trimmed = &raw[start..end];
    match trimmed.iter().rposition(|&b| b == b'/') {
        Some(idx) => &trimmed[idx + 1..],
        None => trimmed,
    }
}

pub fn scan_prohibited_processes(blacklist: &[String], seb_pid: i64) -> Vec<String> {
    let mut prohibited: HashSet<String> = HashSet::with_capacity(blacklist.len());
    let mut has_long_entry = false;
    for entry in blacklist {
        let name = basename_lower(entry);
        if !name.is_empty() {
            if name.len() > 15 {
                has_long_entry = true;
            }
            prohibited.insert(name);
        }
    }
    if prohibited.is_empty() {
        return Vec::new();
    }

    let self_pid = unsafe { libc::getpid() as i64 };
    let direct_ppid = unsafe { libc::getppid() as i64 };
    let mut ppid_cache: HashMap<i64, i64> = HashMap::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut detected: Vec<String> = Vec::new();

    let dir = unsafe { libc::opendir(b"/proc\0".as_ptr() as *const libc::c_char) };
    if dir.is_null() {
        return detected;
    }

    let mut path_buf = [0u8; 64];
    let mut comm_buf = [0u8; 64];
    let mut comm_lower_buf = [0u8; 256];
    let mut exe_buf = [0u8; 512];
    let mut exe_lower_buf = [0u8; 256];
    let mut cmd_buf = [0u8; 4096];
    let mut arg_lower_buf = [0u8; 256];

    loop {
        let entry = unsafe { libc::readdir(dir) };
        if entry.is_null() {
            break;
        }
        let d_name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()).to_bytes() };
        if d_name.is_empty() || !d_name[0].is_ascii_digit() {
            continue;
        }
        let mut pid: i64 = 0;
        let mut numeric = true;
        for &b in d_name {
            if b.is_ascii_digit() {
                pid = pid * 10 + (b - b'0') as i64;
            } else {
                numeric = false;
                break;
            }
        }
        if !numeric || pid <= 1 || pid == self_pid || pid == direct_ppid || pid == seb_pid {
            continue;
        }

        let comm_path = build_proc_path(&mut path_buf, pid, b"comm");
        let comm_len = read_small_file(comm_path, &mut comm_buf);
        let comm_raw = basename_bytes(&comm_buf[..comm_len]);
        let comm_name = lowercase_slice_into(comm_raw, &mut comm_lower_buf);

        let mut matched: Option<String> = None;

        if !comm_name.is_empty() {
            if prohibited.contains(comm_name) {
                matched = Some(comm_name.to_string());
            } else if has_long_entry && comm_name.len() == 15 {
                if let Some(full) = prohibited
                    .iter()
                    .find(|p| p.len() > 15 && p.starts_with(comm_name))
                {
                    matched = Some(full.clone());
                }
            }
        }

        let mut exe_name: &str = "";
        if matched.is_none() {
            let exe_path = build_proc_path(&mut path_buf, pid, b"exe");
            let rlen = unsafe {
                libc::readlink(
                    exe_path,
                    exe_buf.as_mut_ptr() as *mut libc::c_char,
                    exe_buf.len() - 1,
                )
            };
            if rlen > 0 {
                let mut slice = &exe_buf[..rlen as usize];
                if let Some(stripped) = slice.strip_suffix(b" (deleted)") {
                    if let Ok(full_str) = std::str::from_utf8(slice) {
                        if !Path::new(full_str).exists() {
                            slice = stripped;
                        }
                    }
                }
                let base = basename_bytes(slice);
                exe_name = lowercase_slice_into(base, &mut exe_lower_buf);
                if !exe_name.is_empty() && prohibited.contains(exe_name) {
                    matched = Some(exe_name.to_string());
                }
            }
        }

        if matched.is_none() {
            let cmd_path = build_proc_path(&mut path_buf, pid, b"cmdline");
            let clen = read_small_file(cmd_path, &mut cmd_buf);
            if clen > 0 {
                let mut iter = cmd_buf[..clen].split(|&b| b == 0).filter(|s| !s.is_empty());
                if let Some(arg0) = iter.next() {
                    let b0 = lowercase_slice_into(basename_bytes(arg0), &mut arg_lower_buf);
                    if !b0.is_empty() && prohibited.contains(b0) {
                        matched = Some(b0.to_string());
                    }
                }
                if matched.is_none()
                    && (exe_name.is_empty()
                        || is_wrapper_executable(exe_name)
                        || is_wrapper_executable(comm_name))
                {
                    let mut checked = 0usize;
                    for arg in iter {
                        let trimmed = basename_bytes(arg);
                        if trimmed.is_empty() || arg.first() == Some(&b'-') {
                            continue;
                        }
                        let b = lowercase_slice_into(trimmed, &mut arg_lower_buf);
                        if !b.is_empty() && prohibited.contains(b) {
                            matched = Some(b.to_string());
                            break;
                        }
                        checked += 1;
                        if checked >= 4 {
                            break;
                        }
                    }
                }
            }
        }

        if let Some(name) = matched {
            if seb_pid > 1 && is_descendant_of(pid, seb_pid, &mut ppid_cache) {
                continue;
            }
            let label = format!("{name} (PID {pid})");
            if seen.insert(label.clone()) {
                detected.push(label);
            }
        }
    }

    unsafe { libc::closedir(dir) };
    detected.sort_by_key(|s| s.to_lowercase());
    detected
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_blacklist_returns_empty() {
        assert!(scan_prohibited_processes(&[], 0).is_empty());
    }

    #[test]
    fn matches_truncated_comm_and_script_wrappers() {
        let mut set = HashSet::new();
        set.insert("simplescreenrecorder".to_string());
        set.insert("kazam".to_string());
        set.insert("obs".to_string());

        assert_eq!(
            match_prohibited_name(&set, "", "simplescreenrec", &[]),
            Some("simplescreenrecorder".to_string())
        );

        assert_eq!(
            match_prohibited_name(
                &set,
                "python3.12",
                "python3",
                &["/usr/bin/python3".to_string(), "/usr/bin/kazam".to_string()],
            ),
            Some("kazam".to_string())
        );

        assert_eq!(
            match_prohibited_name(
                &set,
                "python3.12",
                "python3",
                &[
                    "/usr/bin/python3".to_string(),
                    "-u".to_string(),
                    "-O".to_string(),
                    "-B".to_string(),
                    "-s".to_string(),
                    "-E".to_string(),
                    "/usr/bin/kazam".to_string(),
                ],
            ),
            Some("kazam".to_string())
        );
    }
}
