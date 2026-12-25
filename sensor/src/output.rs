//! The file that events go to. It is replaced when it has grown too large.
//! Others may move, empty or delete it at any time.

use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;

pub struct Output {
    /// Empty for standard output.
    path: PathBuf,
    file: Option<File>,
    size: u64,
    max_bytes: u64,
    /// Old files to keep.
    keep: u32,
    /// The file may end in the middle of a line.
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
        options.read(true).append(true).create(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o640);
        let mut file = options.open(&self.path)?;
        self.size = file.metadata()?.len();
        let mut last = *b"\n";
        if self.size > 0 {
            file.seek(SeekFrom::End(-1))?;
            file.read_exact(&mut last)?;
        }
        self.broken_line = last != *b"\n";
        self.file = Some(file);
        Ok(())
    }

    /// Lets go of the file if `path` is not its name any more.
    fn look_again(&mut self) {
        let Some(file) = &self.file else { return };
        match (file.metadata(), fs::metadata(&self.path)) {
            (Ok(ours), Ok(there)) if is_same(&ours, &there) => self.size = there.len(),
            _ => self.file = None,
        }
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
        self.look_again();
        if self.file.is_none() {
            self.reopen()?;
        }
        if self.size > 0 && self.size + lines.len() as u64 > self.max_bytes {
            self.file = None;
            self.rotate()?;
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

#[cfg(unix)]
fn is_same(a: &Metadata, b: &Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    (a.dev(), a.ino()) == (b.dev(), b.ino())
}

#[cfg(not(unix))]
fn is_same(_: &Metadata, there: &Metadata) -> bool {
    there.is_file()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn folder(name: &str) -> PathBuf {
        let folder = std::env::temp_dir().join(format!("sensor-{name}-{}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        folder
    }

    #[test]
    fn replaces_the_file_when_it_is_full() {
        let folder = folder("full");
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

    #[test]
    fn goes_on_when_the_file_is_taken_away() {
        let folder = folder("taken");
        let path = folder.join("eve.json");
        let read = |name: &str| fs::read_to_string(folder.join(name)).unwrap_or_default();
        let mut output = Output::open(path.clone(), 10, 3).unwrap();
        for line in ["older\n....", "old\n......", "now\n"] {
            output.write(line).unwrap();
        }
        // Deleted, with older files next to it.
        fs::remove_file(&path).unwrap();
        output.write("new\n").unwrap();
        assert_eq!((read("eve.json"), read("eve.json.1")), ("new\n".into(), "old\n......".into()));
        fs::remove_file(&path).unwrap();
        output.write("a long line\n").unwrap();
        assert_eq!(read("eve.json"), "a long line\n");
        assert_eq!(read("eve.json.2"), "older\n....");
        // Moved, as logrotate does it. Nobody has made a new one.
        fs::rename(&path, folder.join("moved")).unwrap();
        output.write("one\n").unwrap();
        assert_eq!((read("eve.json"), read("moved")), ("one\n".into(), "a long line\n".into()));
        #[cfg(unix)]
        {
            fs::rename(&path, folder.join("moved")).unwrap();
            fs::write(&path, "x\n").unwrap();
            output.write("two\n").unwrap();
            assert_eq!((read("eve.json"), read("moved")), ("x\ntwo\n".into(), "one\n".into()));
        }
        // Emptied. Its size starts again as well.
        fs::write(&path, "").unwrap();
        for line in ["1234\n", "678\n"] {
            output.write(line).unwrap();
        }
        assert_eq!((read("eve.json"), output.errors), ("1234\n678\n".into(), 0));
        drop(output);
        fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn a_broken_line_does_not_spoil_the_next_one() {
        let folder = folder("broken");
        let path = folder.join("eve.json");
        fs::write(&path, "one\n{\"half").unwrap();
        let mut output = Output::open(path.clone(), 100, 3).unwrap();
        output.write("two\n").unwrap();
        output.write("three\n").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "one\n{\"half\ntwo\nthree\n");
        // There is a folder in its place.
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(output.write("lost\n").is_err());
        assert_eq!(output.errors, 1);
        fs::remove_dir(&path).unwrap();
        output.write("four\n").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "four\n");
        drop(output);
        fs::remove_dir_all(&folder).unwrap();
    }
}
