//! The file that events go to. It is replaced when it has grown too large.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::PathBuf;

pub struct Output {
    /// Empty for standard output.
    path: PathBuf,
    file: Option<File>,
    size: u64,
    max_bytes: u64,
    /// Old files to keep.
    keep: u32,
    /// The last write failed, maybe in the middle of a line.
    broken_line: bool,
    pub errors: u64,
}

impl Output {
    pub fn open(path: PathBuf, max_bytes: u64, keep: u32) -> io::Result<Self> {
        let mut output =
            Output { path, file: None, size: 0, max_bytes, keep, broken_line: false, errors: 0 };
        if !output.path.as_os_str().is_empty() {
            output.reopen()?;
        }
        Ok(output)
    }

    fn reopen(&mut self) -> io::Result<()> {
        let mut options = OpenOptions::new();
        options.append(true).create(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o640);
        let file = options.open(&self.path)?;
        self.size = file.metadata()?.len();
        self.file = Some(file);
        Ok(())
    }

    /// Writes whole lines. A failure is counted and the lines are lost; the
    /// next call tries again.
    pub fn write(&mut self, lines: &str) -> io::Result<()> {
        if lines.is_empty() {
            return Ok(());
        }
        let result = self.try_write(lines);
        if result.is_err() {
            self.errors += 1;
            self.broken_line = true;
            self.file = None;
        }
        result
    }

    fn try_write(&mut self, lines: &str) -> io::Result<()> {
        if self.path.as_os_str().is_empty() {
            let mut out = io::stdout().lock();
            out.write_all(lines.as_bytes())?;
            return out.flush();
        }
        if self.size > 0 && self.size + lines.len() as u64 > self.max_bytes {
            self.file = None;
            self.rotate()?;
        }
        if self.file.is_none() {
            self.reopen()?;
        }
        let Some(file) = &mut self.file else { return Ok(()) };
        if self.broken_line {
            file.write_all(b"\n")?;
            self.broken_line = false;
        }
        file.write_all(lines.as_bytes())?;
        self.size += lines.len() as u64;
        Ok(())
    }

    /// `eve.json` becomes `eve.json.1`, that becomes `eve.json.2`, and so on.
    fn rotate(&self) -> io::Result<()> {
        let numbered = |n: u32| {
            let mut name = self.path.clone().into_os_string();
            name.push(format!(".{n}"));
            name
        };
        for n in (1..self.keep).rev() {
            match fs::rename(numbered(n), numbered(n + 1)) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
        }
        fs::rename(&self.path, numbered(1))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn replaces_the_file_when_it_is_full() {
        let folder = std::env::temp_dir().join(format!("sensor-output-{}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        let path = folder.join("eve.json");
        let mut output = Output::open(path.clone(), 10, 2).unwrap();
        for line in ["one\n", "two\n", "three\n", "four\n", "five\n", "six\n", "seven\n"] {
            output.write(line).unwrap();
        }
        let read = |name: &str| fs::read_to_string(folder.join(name)).unwrap();
        assert_eq!(read("eve.json"), "six\nseven\n");
        assert_eq!(read("eve.json.1"), "four\nfive\n");
        assert_eq!(read("eve.json.2"), "three\n");
        assert_eq!(fs::read_dir(&folder).unwrap().count(), 3);
        // Goes on where it left off.
        let mut output = Output::open(path, 100, 2).unwrap();
        output.write("eight\n").unwrap();
        assert_eq!(read("eve.json"), "six\nseven\neight\n");
        drop(output);
        fs::remove_dir_all(&folder).unwrap();
    }
}
