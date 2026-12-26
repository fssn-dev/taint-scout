const std = @import("std");

const SinkKind = enum(u8) {
    exec_proc,
    eval_code,
    deserialization,
    file_io,
    sql_query,
};

// Structure of Arrays (SoA): each attribute lives in its own contiguous array (9 bytes per hit)
const Candidate = struct {
    file_idx: u32,
    line_num: u32,
    kind: SinkKind,
};

const SinkRule = struct {
    pattern: []const u8,
    kind: SinkKind,
};

// Compile-time rule table separating data from execution flow
const SINK_RULES = [_]SinkRule{
    .{ .pattern = "subprocess.", .kind = .exec_proc },
    .{ .pattern = "os.system", .kind = .exec_proc },
    .{ .pattern = "child_process", .kind = .exec_proc },
    .{ .pattern = "execSync", .kind = .exec_proc },
    .{ .pattern = "eval(", .kind = .eval_code },
    .{ .pattern = "exec(", .kind = .eval_code },
    .{ .pattern = "pickle.loads", .kind = .deserialization },
    .{ .pattern = "yaml.load(", .kind = .deserialization },
    .{ .pattern = "fs.readFile", .kind = .file_io },
    .{ .pattern = "fs.writeFile", .kind = .file_io },
    .{ .pattern = "send_file(", .kind = .file_io },
    .{ .pattern = "FileResponse(", .kind = .file_io },
    .{ .pattern = "cursor.execute(", .kind = .sql_query },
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
        std.mem.endsWith(u8, name, ".ts");
}

fn detectSink(raw_line: []const u8) ?SinkKind {
    // Strip leading whitespace and skip commented lines immediately
    const line = std.mem.trimStart(u8, raw_line, " \t\r");
    if (line.len == 0 or line[0] == '#' or std.mem.startsWith(u8, line, "//")) {
        return null;
    }

    for (SINK_RULES) |rule| {
        if (std.mem.indexOf(u8, line, rule.pattern) != null) {
            return rule.kind;
        }
    }
    return null;
}

// Slice-batched JSON escaping to minimize writer calls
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

    // Flat contiguous string pool + u32 offset table (zero pointer overhead, pure DOD/6NF)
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
        var it = std.mem.splitScalar(u8, entry.path, '/');
        while (it.next()) |part| {
            if (isIgnoredDir(part)) {
                skip = true;
                break;
            }
        }
        if (skip) continue;

        const stat = dir.statFile(io, entry.path, .{}) catch continue;
        // Skip empty files and generated bundles larger than 250 KB
        if (stat.size > 250 * 1024 or stat.size == 0) continue;

        const content = dir.readFileAlloc(io, entry.path, alloc, .limited(250 * 1024)) catch continue;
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
