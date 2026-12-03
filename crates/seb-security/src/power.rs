use gio::prelude::*;
use glib::ToVariant;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

pub struct PowerInhibitor {
    child: Option<Child>,
    login_fd_list: Option<gio::UnixFDList>,
    session_inhibits: Vec<(
        gio::DBusConnection,
        &'static str,
        &'static str,
        &'static str,
        &'static str,
        u32,
    )>,
    required: bool,
}

impl PowerInhibitor {
    pub fn new() -> Self {
        Self {
            child: None,
            login_fd_list: None,
            session_inhibits: Vec::new(),
            required: false,
        }
    }

    pub fn start(&mut self, required: bool) -> Result<(), String> {
        self.stop();
        self.required = required;
        if !required {
            return Ok(());
        }

        if let Ok(sys) = gio::bus_get_sync(gio::BusType::System, gio::Cancellable::NONE) {
            let args = ("idle:sleep", "Safe Exam Browser", "Exam session", "block").to_variant();
            if let Ok((_reply, fd_list)) = sys.call_with_unix_fd_list_sync(
                Some("org.freedesktop.login1"),
                "/org/freedesktop/login1",
                "org.freedesktop.login1.Manager",
                "Inhibit",
                Some(&args),
                None,
                gio::DBusCallFlags::NONE,
                2000,
                gio::UnixFDList::NONE,
                gio::Cancellable::NONE,
            ) {
                if fd_list.length() > 0 {
                    self.login_fd_list = Some(fd_list);
                }
            }
        }

        if let Ok(sess) = gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE) {
            let ss_args = ("Safe Exam Browser", "Exam session").to_variant();
            for (dest, path, iface, uninhibit) in [
                (
                    "org.freedesktop.ScreenSaver",
                    "/org/freedesktop/ScreenSaver",
                    "org.freedesktop.ScreenSaver",
                    "UnInhibit",
                ),
                (
                    "org.freedesktop.ScreenSaver",
                    "/ScreenSaver",
                    "org.freedesktop.ScreenSaver",
                    "UnInhibit",
                ),
            ] {
                if let Ok(reply) = sess.call_sync(
                    Some(dest),
                    path,
                    iface,
                    "Inhibit",
                    Some(&ss_args),
                    None,
                    gio::DBusCallFlags::NONE,
                    2000,
                    gio::Cancellable::NONE,
                ) {
                    if let Some(cookie) = reply.child_value(0).get::<u32>() {
                        self.session_inhibits
                            .push((sess.clone(), dest, path, iface, uninhibit, cookie));
                        break;
                    }
                }
            }

            let gnome_args = ("Safe Exam Browser", 0u32, "Exam session", 12u32).to_variant();
            if let Ok(reply) = sess.call_sync(
                Some("org.gnome.SessionManager"),
                "/org/gnome/SessionManager",
                "org.gnome.SessionManager",
                "Inhibit",
                Some(&gnome_args),
                None,
                gio::DBusCallFlags::NONE,
                2000,
                gio::Cancellable::NONE,
            ) {
                if let Some(cookie) = reply.child_value(0).get::<u32>() {
                    self.session_inhibits.push((
                        sess,
                        "org.gnome.SessionManager",
                        "/org/gnome/SessionManager",
                        "org.gnome.SessionManager",
                        "Uninhibit",
                        cookie,
                    ));
                }
            }
        }

        if self.login_fd_list.is_some() || !self.session_inhibits.is_empty() {
            return Ok(());
        }

        let mut child = Command::new("systemd-inhibit")
            .args([
                "--what=idle:sleep",
                "--mode=block",
                "--who=Safe Exam Browser",
                "--why=Exam session",
                "sleep",
                "infinity",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| {
                "Unable to acquire power/sleep inhibitor via D-Bus (login1/ScreenSaver) or systemd-inhibit."
                    .to_string()
            })?;

        thread::sleep(Duration::from_millis(100));
        if let Ok(Some(_)) = child.try_wait() {
            return Err(
                "systemd-inhibit exited immediately; cannot enforce always-on policy.".to_string(),
            );
        }
        self.child = Some(child);
        Ok(())
    }

    pub fn is_alive(&mut self) -> bool {
        if !self.required {
            return true;
        }
        if self.login_fd_list.is_some() || !self.session_inhibits.is_empty() {
            return true;
        }
        let Some(ref mut c) = self.child else {
            return false;
        };
        match c.try_wait() {
            Ok(None) => true,
            _ => {
                self.child = None;
                false
            }
        }
    }

    pub fn stop(&mut self) {
        self.required = false;
        self.login_fd_list.take();
        for (conn, dest, path, iface, method, cookie) in self.session_inhibits.drain(..) {
            let arg = (cookie,).to_variant();
            let _ = conn.call_sync(
                Some(dest),
                path,
                iface,
                method,
                Some(&arg),
                None,
                gio::DBusCallFlags::NONE,
                1000,
                gio::Cancellable::NONE,
            );
        }
        if let Some(mut c) = self.child.take() {
            if matches!(c.try_wait(), Ok(None)) {
                unsafe {
                    libc::kill(c.id() as libc::pid_t, libc::SIGTERM);
                }
                let deadline = Instant::now() + Duration::from_secs(1);
                loop {
                    if let Ok(Some(_)) = c.try_wait() {
                        break;
                    }
                    if Instant::now() >= deadline {
                        let _ = c.kill();
                        let _ = c.wait();
                        break;
                    }
                    thread::sleep(Duration::from_millis(25));
                }
            }
        }
    }
}

impl Default for PowerInhibitor {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for PowerInhibitor {
    fn drop(&mut self) {
        self.stop();
    }
}
