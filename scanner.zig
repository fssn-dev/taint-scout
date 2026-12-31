const std = @import("std");

const SinkKind = enum(u8) {
    exec_proc,
    eval_code,
    deserialization,
    file_io,
    sql_query,
};

// Structure of Arrays (SoA): 9 bytes per candidate in contiguous memory
const Candidate = struct {
    file_idx: u32,
    line_num: u32,
    kind: SinkKind,
};

const SinkRule = struct {
    pattern: []const u8,
    kind: SinkKind,
};

const SINK_RULES = [_]SinkRule{
    // Command / Process Execution
    .{ .pattern = "subprocess.", .kind = .exec_proc },
    .{ .pattern = "os.system", .kind = .exec_proc },
    .{ .pattern = "os.popen", .kind = .exec_proc },
    .{ .pattern = "shell=True", .kind = .exec_proc },
    .{ .pattern = "child_process", .kind = .exec_proc },
    .{ .pattern = "execSync(", .kind = .exec_proc },
    .{ .pattern = "execFile(", .kind = .exec_proc },
    .{ .pattern = "execFileSync(", .kind = .exec_proc },
    .{ .pattern = "spawn(", .kind = .exec_proc },
    .{ .pattern = "spawnSync(", .kind = .exec_proc },
    .{ .pattern = "Bun.spawn", .kind = .exec_proc },
    .{ .pattern = "Deno.Command", .kind = .exec_proc },

    // Dynamic Code Evaluation
    .{ .pattern = "eval(", .kind = .eval_code },
    .{ .pattern = "exec(", .kind = .eval_code },
    .{ .pattern = "compile(", .kind = .eval_code },
    .{ .pattern = "new Function(", .kind = .eval_code },
    .{ .pattern = "vm.runIn", .kind = .eval_code },

    // Unsafe Deserialization
    .{ .pattern = "pickle.loads", .kind = .deserialization },
    .{ .pattern = "pickle.load(", .kind = .deserialization },
    .{ .pattern = "yaml.load(", .kind = .deserialization },
    .{ .pattern = "marshal.loads", .kind = .deserialization },
    .{ .pattern = "torch.load(", .kind = .deserialization },
    .{ .pattern = "joblib.load(", .kind = .deserialization },

    // Arbitrary File I/O / Path Traversal
    .{ .pattern = "fs.readFile", .kind = .file_io },
    .{ .pattern = "fs.writeFile", .kind = .file_io },
    .{ .pattern = "readFileSync(", .kind = .file_io },
    .{ .pattern = "writeFileSync(", .kind = .file_io },
    .{ .pattern = "createReadStream(", .kind = .file_io },
    .{ .pattern = "createWriteStream(", .kind = .file_io },
    .{ .pattern = "fs.promises", .kind = .file_io },
    .{ .pattern = "fs/promises", .kind = .file_io },
    .{ .pattern = "Bun.file(", .kind = .file_io },
    .{ .pattern = "Bun.write(", .kind = .file_io },
    .{ .pattern = "send_file(", .kind = .file_io },
    .{ .pattern = "FileResponse(", .kind = .file_io },

    // SQL Execution Sinks
    .{ .pattern = "cursor.execute(", .kind = .sql_query },
    .{ .pattern = ".executemany(", .kind = .sql_query },
    .{ .pattern = ".query(", .kind = .sql_query },
    .{ .pattern = "db.exec(", .kind = .sql_query },
    .{ .pattern = "db.run(", .kind = .sql_query },
    .{ .pattern = "db.all(", .kind = .sql_query },
    .{ .pattern = "db.get(", .kind = .sql_query },
};

fn buildBucket(comptime byte: u8) []const SinkRule {
    comptime {
        var count: usize = 0;
        for (SINK_RULES) |rule| {
            if (rule.pattern[0] == byte) count += 1;
        }
        var res: [count]SinkRule = undefined;
        var idx: usize = 0;
        for (SINK_RULES) |rule| {
            if (rule.pattern[0] == byte) {
                res[idx] = rule;
                idx += 1;
            }
        }
        const final = res;
        return &final;
    }
}

const DISPATCH_TABLE: [256][]const SinkRule = blk: {
    @setEvalBranchQuota(50_000);
    var table: [256][]const SinkRule = undefined;
    for (0..256) |byte| {
        table[byte] = buildBucket(@intCast(byte));
    }
    break :blk table;
};

const SQL_KEYWORDS = [_][]const u8{
    "SELECT ",
    "INSERT INTO ",
    "UPDATE ",
    "DELETE FROM ",
    "DROP TABLE ",
    "select ",
    "insert into ",
    "update ",
    "delete from ",
};

const IGNORE_DIRS = [_][]const u8{
    ".git",
    "node_modules",
    "venv",
    ".venv",
    "__pycache__",
    "dist",
    "build",
    "test",
    "tests",
    "_tests_",
    "__tests__",
    "spec",
    "docs",
    "examples",
    "vendor",
};

const MAX_FILE_SIZE = 256 * 1024;

fn isIgnoredDir(name: []const u8) bool {
    for (IGNORE_DIRS) |ignored| {
        if (std.mem.eql(u8, name, ignored)) return true;
    }
    return false;
}

fn isValidExt(name: []const u8) bool {
    if (std.mem.endsWith(u8, name, ".min.js")) return false;
    return std.mem.endsWith(u8, name, ".py") or
        std.mem.endsWith(u8, name, ".js") or
        std.mem.endsWith(u8, name, ".ts") or
        std.mem.endsWith(u8, name, ".mjs") or
        std.mem.endsWith(u8, name, ".cjs");
}

fn hasInterpolatedSql(line: []const u8) bool {
    const has_js_interp = std.mem.indexOfScalar(u8, line, '`') != null and
        std.mem.indexOf(u8, line, "${") != null;
    const has_py_interp = (std.mem.indexOf(u8, line, "f\"") != null or
        std.mem.indexOf(u8, line, "f'") != null) and
        std.mem.indexOfScalar(u8, line, '{') != null;

    if (!has_js_interp and !has_py_interp) return false;

    for (SQL_KEYWORDS) |kw| {
        if (std.mem.indexOf(u8, line, kw) != null) {
            return true;
        }
    }
    return false;
}

fn detectSink(raw_line: []const u8) ?SinkKind {
    const line = std.mem.trimStart(u8, raw_line, " \t\r");
    if (line.len == 0 or line[0] == '#' or std.mem.startsWith(u8, line, "//")) {
        return null;
    }

    var saw_brace = false;

    // Single linear pass over the line using comptime first-byte dispatch
    for (line, 0..) |c, i| {
        if (c == '{') saw_brace = true;

        const bucket = DISPATCH_TABLE[c];
        if (bucket.len == 0) continue;

        const rem = line[i..];
        for (bucket) |rule| {
            if (rem.len >= rule.pattern.len and
                std.mem.eql(u8, rem[0..rule.pattern.len], rule.pattern))
            {
                return rule.kind;
            }
        }
    }

    // Only check for interpolated SQL if '{' was actually observed on this line
    if (saw_brace and hasInterpolatedSql(line)) {
        return .sql_query;
    }

    return null;
}

fn writeJsonEscaped(writer: anytype, s: []const u8) !void {
    var start: usize = 0;
    for (s, 0..) |c, i| {
        const esc: ?[]const u8 = switch (c) {
            '"' => "\\\"",
            '\\' => "\\\\",
            '\n' => "\\n",
            '\r' => "\\r",
            '\t' => "\\t",
            else => null,
        };
        if (esc) |seq| {
            if (i > start) try writer.writeAll(s[start..i]);
            try writer.writeAll(seq);
            start = i + 1;
        }
    }
    if (start < s.len) try writer.writeAll(s[start..]);
}

pub fn main(init: std.process.Init) !void {
    const alloc = init.arena.allocator();
    const io = init.io;

    var args_it = try init.minimal.args.iterateAllocator(alloc);
    _ = args_it.next();
    const target_path = args_it.next() orelse {
        std.debug.print("Usage: scanner <target_directory>\n", .{});
        std.process.exit(1);
    };

    const cwd = std.Io.Dir.cwd();
    var dir = try cwd.openDir(io, target_path, .{ .iterate = true });
    defer dir.close(io);

    // Single reusable 256 KB buffer: O(1) memory for file contents across entire walk
    const file_buf = try alloc.alloc(u8, MAX_FILE_SIZE);

    // Flat contiguous string pool + u32 offset table (pure DOD/6NF)
    var path_bytes: std.ArrayList(u8) = .empty;
    var path_offsets: std.ArrayList(u32) = .empty;
    try path_offsets.append(alloc, 0);

    // SoA candidate table
    var candidates: std.MultiArrayList(Candidate) = .empty;

    var walker = try dir.walk(alloc);
    defer walker.deinit();

    while (try walker.next(io)) |entry| {
        if (entry.kind != .file or !isValidExt(entry.basename)) continue;

        var skip = false;
        var it = std.mem.splitScalar(u8, entry.path, std.fs.path.sep);
        while (it.next()) |part| {
            if (isIgnoredDir(part)) {
                skip = true;
                break;
            }
        }
        if (skip) continue;

        const stat = dir.statFile(io, entry.path, .{}) catch continue;
        if (stat.size > MAX_FILE_SIZE or stat.size == 0) continue;

        const content = dir.readFile(io, entry.path, file_buf) catch continue;
        const file_idx: u32 = @intCast(path_offsets.items.len - 1);
        var registered_file = false;

        var line_num: u32 = 1;
        var lines = std.mem.splitScalar(u8, content, '\n');
        while (lines.next()) |line| : (line_num += 1) {
            if (line.len > 250) continue; // Skip minified lines
            if (detectSink(line)) |kind| {
                if (!registered_file) {
                    try path_bytes.appendSlice(alloc, entry.path);
                    try path_offsets.append(alloc, @intCast(path_bytes.items.len));
                    registered_file = true;
                }
                try candidates.append(alloc, .{
                    .file_idx = file_idx,
                    .line_num = line_num,
                    .kind = kind,
                });
            }
        }
    }

    var stdout_buf: [4096]u8 = undefined;
    var stdout_writer = std.Io.File.stdout().writer(io, &stdout_buf);
    const stdout = &stdout_writer.interface;

    const slice = candidates.slice();
    for (0..slice.len) |i| {
        const f_idx = slice.items(.file_idx)[i];
        const l_num = slice.items(.line_num)[i];
        const kind = slice.items(.kind)[i];

        const p_start = path_offsets.items[f_idx];
        const p_end = path_offsets.items[f_idx + 1];
        const rel_path = path_bytes.items[p_start..p_end];

        try stdout.writeAll("{\"file\":\"");
        try writeJsonEscaped(stdout, rel_path);
        try stdout.print("\",\"line\":{d},\"kind\":\"{s}\"}}\n", .{ l_num, @tagName(kind) });
    }
    try stdout.flush();
}
