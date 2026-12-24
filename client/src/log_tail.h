#ifndef SEAHORSE_LOG_TAIL_H
#define SEAHORSE_LOG_TAIL_H

// Offset-tracking log tailer for Linux auth/syslog files. Handles rotation
// (inode change or shrink, including copytruncate) and optional leftover
// read from path.1 when the inode moved there. First observation of a path
// baselines at EOF so a fresh agent does not flood historical logs.
//
// A read ends after a newline, so a line the logger is still writing is left
// for the next read. Whatever does not fit in one read is left as well.
//
// Windows agents do not compile this header into the scrape path
// (see win_event_log.h). Tests include it on Linux.

#include <cstdint>
#include <cstdio>
#include <string>
#include <map>
#include <vector>
#include <fstream>
#include <sstream>
#include <sys/stat.h>

struct FileCursor {
    std::string path;
    uint64_t    inode  = 0;
    uint64_t    offset = 0;
};

struct TailRead {
    FileCursor  cursor;          // state to commit once the data has arrived
    std::string data;            // newly read bytes (may be empty on baseline)
    bool        baseline = false;
    bool        rotated  = false;
    std::string rotated_leftover; // leftover from path.1, if any (already in data)
};

class LogTailTracker {
public:
    explicit LogTailTracker(std::string state_path)
        : state_path_(std::move(state_path))
    {
        load();
    }

    const std::string& state_path() const { return state_path_; }

    TailRead read_new(const std::string& path, size_t max_bytes) {
        TailRead out;
        out.cursor.path = path;

        struct stat st {};
        if (stat(path.c_str(), &st) != 0) {
            // File not present -- keep any previous cursor so a later reappearance
            // with the same inode can resume; if unseen, leave empty.
            if (const FileCursor* known = position_of(path)) out.cursor = *known;
            return out;
        }

        const size_t   limit = max_bytes;
        const uint64_t ino  = static_cast<uint64_t>(st.st_ino);
        const uint64_t size = static_cast<uint64_t>(st.st_size);

        const FileCursor* known = position_of(path);
        if (!known) {
            // First sight of this path: baseline at EOF, no historical flood.
            out.cursor.inode  = ino;
            out.cursor.offset = size;
            out.baseline = true;
            return out;
        }

        const FileCursor prev = *known;
        uint64_t start = prev.offset;

        if (prev.inode != 0 && (ino != prev.inode || size < prev.offset)) {
            out.rotated = true;
            // If logrotate moved the old file to path.1, drain the remainder.
            if (prev.inode != 0) {
                std::string rotated = path + ".1";
                struct stat st1 {};
                if (stat(rotated.c_str(), &st1) == 0 &&
                    static_cast<uint64_t>(st1.st_ino) == prev.inode &&
                    static_cast<uint64_t>(st1.st_size) > prev.offset) {
                    const uint64_t leftover = static_cast<uint64_t>(st1.st_size) - prev.offset;
                    std::string chunk = read_at(rotated, prev.offset, leftover, limit);
                    if (!chunk.empty() && leftover > limit) {
                        // Too much for one read: stay on the old file.
                        keep_whole_lines(chunk, true);
                        out.cursor.inode  = prev.inode;
                        out.cursor.offset = prev.offset + chunk.size();
                        out.rotated_leftover = chunk;
                        out.data = std::move(chunk);
                        return out;
                    }
                    max_bytes -= chunk.size();
                    // Nothing more is coming: its last line is complete as it
                    // is, and must not run into the new file's first one.
                    if (!chunk.empty() && chunk.back() != '\n') chunk += '\n';
                    out.rotated_leftover = chunk;
                    out.data.append(chunk);
                }
            }
            start = 0;
        }

        out.cursor.inode = ino;
        if (start > size) start = 0;
        std::string chunk = read_at(path, start, size - start, max_bytes);
        keep_whole_lines(chunk, chunk.size() == limit);
        out.cursor.offset = start + chunk.size();
        out.data.append(chunk);
        return out;
    }

    // Later reads continue at `c`. Not saved: after a restart or rewind() the
    // agent reads again from what commit() stored.
    void advance(const FileCursor& c) {
        if (!c.path.empty()) read_to_[c.path] = c;
    }

    // Read again from the committed positions.
    void rewind() { read_to_.clear(); }

    // Where the next read of `path` starts; null when it was never read.
    const FileCursor* position_of(const std::string& path) const {
        const auto it = read_to_.find(path);
        return it != read_to_.end() ? &it->second : cursor_for(path);
    }

    void commit(const FileCursor& c) {
        if (c.path.empty()) return;
        cursors_[c.path] = c;
        save();
    }

    void load() {
        cursors_.clear();
        std::ifstream f(state_path_);
        if (!f) return;
        std::string line;
        while (std::getline(f, line)) {
            if (line.empty() || line[0] == '#') continue;
            // inode \t offset \t path  (path may contain spaces)
            auto t1 = line.find('\t');
            if (t1 == std::string::npos) continue;
            auto t2 = line.find('\t', t1 + 1);
            if (t2 == std::string::npos) continue;
            FileCursor c;
            try {
                c.inode  = static_cast<uint64_t>(std::stoull(line.substr(0, t1)));
                c.offset = static_cast<uint64_t>(std::stoull(line.substr(t1 + 1, t2 - t1 - 1)));
            } catch (...) { continue; }
            c.path = line.substr(t2 + 1);
            if (!c.path.empty()) cursors_[c.path] = c;
        }
    }

    // Into a new file that then takes the place of the old one. Written in place, a
    // crash or a full disk left an empty file, and the agent went on at the end of
    // the logs. This way the old positions stay.
    void save() const {
        const std::string fresh = state_path_ + ".new";
        std::ofstream f(fresh, std::ios::trunc);
        f << "# seahorse log tail state: inode\\toffset\\tpath\n";
        for (const auto& kv : cursors_) {
            const auto& c = kv.second;
            f << c.inode << '\t' << c.offset << '\t' << c.path << '\n';
        }
        f.close();
        if (!f || std::rename(fresh.c_str(), state_path_.c_str()) != 0) std::remove(fresh.c_str());
    }

    const FileCursor* cursor_for(const std::string& path) const {
        auto it = cursors_.find(path);
        return it == cursors_.end() ? nullptr : &it->second;
    }

private:
    static std::string read_at(const std::string& path, uint64_t offset, uint64_t available,
                               size_t limit) {
        const size_t want = available < limit ? static_cast<size_t>(available) : limit;
        std::string chunk;
        std::ifstream f;
        if (want > 0) f.open(path, std::ios::binary);
        if (want == 0 || !f) return chunk;
        f.seekg(static_cast<std::streamoff>(offset));
        chunk.resize(want);
        f.read(&chunk[0], static_cast<std::streamsize>(want));
        chunk.resize(static_cast<size_t>(f.gcount()));
        return chunk;
    }

    // Cuts the chunk after its last newline. Without any newline there is only
    // the start of a line: it waits for the rest, unless the chunk is `full`
    // -- a line longer than one read has to go out in pieces, or the tail
    // would stand still at it.
    static void keep_whole_lines(std::string& chunk, bool full) {
        const size_t nl = chunk.rfind('\n');
        if (nl != std::string::npos) chunk.resize(nl + 1);
        else if (!full) chunk.clear();
    }

    std::string state_path_;
    std::map<std::string, FileCursor> cursors_;  // committed
    std::map<std::string, FileCursor> read_to_;  // ahead of the committed ones
};

// Split a byte blob into individual lines, dropping empty ones. Keeps the
// original line text without the terminating newline.
inline std::vector<std::string> split_log_lines(const std::string& data) {
    std::vector<std::string> lines;
    size_t i = 0;
    while (i < data.size()) {
        size_t j = data.find('\n', i);
        if (j == std::string::npos) j = data.size();
        std::string line = data.substr(i, j - i);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (!line.empty()) lines.push_back(std::move(line));
        i = (j < data.size()) ? j + 1 : data.size();
    }
    return lines;
}

#endif
