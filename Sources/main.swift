// Memory Pressure — a tiny menu bar app for Apple Silicon Macs.
// Shows the kernel's memory pressure level (green / yellow / red, same as
// Activity Monitor), a pressure gauge, a 10-minute history graph, a memory
// breakdown, swap usage and the processes using the most memory.

import AppKit
import SwiftUI
import Darwin
import ServiceManagement
import UserNotifications

// MARK: - Model

enum PressureLevel: Int {
    case normal = 1
    case warning = 2
    case critical = 4

    var nsColor: NSColor {
        switch self {
        case .normal: return .systemGreen
        case .warning: return .systemYellow
        case .critical: return .systemRed
        }
    }

    var color: Color { Color(nsColor: nsColor) }

    var title: String {
        switch self {
        case .normal: return "Normal"
        case .warning: return "Elevated"
        case .critical: return "Critical"
        }
    }

    var explanation: String {
        switch self {
        case .normal:
            return "Memory is being used efficiently. Nothing to worry about."
        case .warning:
            return "macOS is compressing memory and may start swapping. Things can slow down."
        case .critical:
            return "Your Mac is short on memory. Quit apps you aren't using to free some up."
        }
    }
}

struct MemorySnapshot {
    var date = Date()
    var pressurePercent: Double = 0
    var level: PressureLevel = .normal
    var total: UInt64 = 0
    var app: UInt64 = 0
    var wired: UInt64 = 0
    var compressed: UInt64 = 0
    var cached: UInt64 = 0
    var swapUsed: UInt64 = 0
    var swapTotal: UInt64 = 0

    var used: UInt64 { app + wired + compressed }
    var free: UInt64 {
        let taken = used + cached
        return total > taken ? total - taken : 0
    }
}

struct HistorySample {
    let percent: Double
    let level: PressureLevel
}

struct ProcessMemory: Identifiable {
    let id: pid_t
    let name: String
    let bytes: UInt64
    let icon: NSImage?
}

struct Launcher {
    let name: String
    let pid: pid_t
    let icon: NSImage?
}

struct ProcessDetails {
    var executablePath: String?
    var appBundleName: String?
    var workingDirectory: String?
    var commandLine: String = ""
    var startedBy: Launcher?
    var launchChain: [String] = []
    var user: String?
    var startDate: Date?
}

// MARK: - Process inspection (who started it, where it lives, how it was run)

enum ProcessInspector {
    private typealias ResponsibleFn = @convention(c) (pid_t) -> pid_t

    /// macOS tracks a "responsible" process for everything it runs: the app the
    /// user would see as the owner (e.g. Terminal for a command typed there).
    private static let responsibleFn: ResponsibleFn? = {
        let rtldDefault = UnsafeMutableRawPointer(bitPattern: -2)
        guard let sym = dlsym(rtldDefault, "responsibility_get_pid_responsible_for_pid") else { return nil }
        return unsafeBitCast(sym, to: ResponsibleFn.self)
    }()

    static func path(_ pid: pid_t) -> String? {
        var buf = [CChar](repeating: 0, count: 4096)
        let n = proc_pidpath(pid, &buf, UInt32(buf.count))
        return n > 0 ? String(cString: buf) : nil
    }

    static func bsdInfo(_ pid: pid_t) -> proc_bsdinfo? {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        let r = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size)
        return r == size ? info : nil
    }

    static func shortName(_ pid: pid_t) -> String? {
        var buf = [CChar](repeating: 0, count: 256)
        return proc_name(pid, &buf, UInt32(buf.count)) > 0 ? String(cString: buf) : nil
    }

    /// Path of the outermost .app bundle the executable lives in, if any.
    static func appBundlePath(for path: String) -> String? {
        guard let r = path.range(of: ".app/") else { return nil }
        return String(path[path.startIndex..<r.lowerBound]) + ".app"
    }

    static func displayName(_ pid: pid_t) -> String {
        if let app = NSRunningApplication(processIdentifier: pid), let name = app.localizedName {
            return name
        }
        if let p = path(pid) { return (p as NSString).lastPathComponent }
        return shortName(pid) ?? "pid \(pid)"
    }

    static func icon(_ pid: pid_t) -> NSImage? {
        if let icon = NSRunningApplication(processIdentifier: pid)?.icon { return icon }
        if let p = path(pid), let bundle = appBundlePath(for: p) {
            return NSWorkspace.shared.icon(forFile: bundle)
        }
        return nil
    }

    static func workingDirectory(_ pid: pid_t) -> String? {
        var info = proc_vnodepathinfo()
        let size = Int32(MemoryLayout<proc_vnodepathinfo>.size)
        guard proc_pidinfo(pid, PROC_PIDVNODEPATHINFO, 0, &info, size) == size else { return nil }
        let cwd = withUnsafeBytes(of: info.pvi_cdir.vip_path) { raw in
            String(decoding: raw.prefix(while: { $0 != 0 }), as: UTF8.self)
        }
        return cwd.isEmpty ? nil : cwd
    }

    /// The process's argv, read via KERN_PROCARGS2.
    static func arguments(_ pid: pid_t) -> [String] {
        var mib: [Int32] = [CTL_KERN, KERN_ARGMAX]
        var argmax: Int32 = 0
        var size = MemoryLayout<Int32>.size
        guard sysctl(&mib, 2, &argmax, &size, nil, 0) == 0, argmax > 0 else { return [] }

        var buffer = [UInt8](repeating: 0, count: Int(argmax))
        mib = [CTL_KERN, KERN_PROCARGS2, pid]
        size = Int(argmax)
        guard sysctl(&mib, 3, &buffer, &size, nil, 0) == 0, size > MemoryLayout<Int32>.size else { return [] }

        let argc = buffer.withUnsafeBytes { $0.load(as: Int32.self) }
        var i = MemoryLayout<Int32>.size

        // Skip the saved executable path and the NUL padding after it.
        while i < size && buffer[i] != 0 { i += 1 }
        while i < size && buffer[i] == 0 { i += 1 }

        var args: [String] = []
        while args.count < Int(argc) && i < size {
            let start = i
            while i < size && buffer[i] != 0 { i += 1 }
            args.append(String(decoding: buffer[start..<i], as: UTF8.self))
            i += 1
        }
        return args
    }

    static func details(for pid: pid_t) -> ProcessDetails {
        var d = ProcessDetails()
        d.executablePath = path(pid)
        if let p = d.executablePath, let bundle = appBundlePath(for: p) {
            d.appBundleName = ((bundle as NSString).lastPathComponent as NSString).deletingPathExtension
        }
        d.workingDirectory = workingDirectory(pid)

        let args = arguments(pid)
        d.commandLine = args.enumerated().map { index, arg in
            var a = index == 0 ? (arg as NSString).lastPathComponent : tildify(arg)
            if a.isEmpty || a.contains(" ") { a = "\"\(a)\"" }
            return a
        }.joined(separator: " ")

        let info = bsdInfo(pid)
        if let info {
            if let pw = getpwuid(info.pbi_uid) { d.user = String(cString: pw.pointee.pw_name) }
            d.startDate = Date(timeIntervalSince1970: TimeInterval(info.pbi_start_tvsec))
        }

        // Walk up the parent chain: process ← parent ← grandparent ← … ← launchd
        var chain: [String] = []
        var current = pid
        var parentPid: pid_t = 0
        for step in 0..<10 {
            guard let bi = bsdInfo(current) else { break }
            let ppid = pid_t(bi.pbi_ppid)
            if step == 0 { parentPid = ppid }
            if ppid <= 0 { break }
            chain.append(ppid == 1 ? "launchd" : "\(displayName(ppid)) (\(ppid))")
            if ppid == 1 { break }
            current = ppid
        }
        d.launchChain = chain

        if let fn = responsibleFn {
            let r = fn(pid)
            if r > 0 && r != pid {
                d.startedBy = Launcher(name: displayName(r), pid: r, icon: icon(r))
            }
        }
        if d.startedBy == nil {
            if parentPid == 1 {
                d.startedBy = Launcher(name: "macOS launchd (background service / login item)", pid: 1, icon: nil)
            } else if parentPid > 1 {
                d.startedBy = Launcher(name: displayName(parentPid), pid: parentPid, icon: icon(parentPid))
            }
        }
        return d
    }
}

func tildify(_ path: String) -> String {
    let home = NSHomeDirectory()
    return path.hasPrefix(home) ? "~" + path.dropFirst(home.count) : path
}

// MARK: - Reading memory stats from the kernel

enum MemoryReader {
    private static let host: mach_port_t = mach_host_self()

    static let pageSize: UInt64 = {
        var size: vm_size_t = 0
        if host_page_size(mach_host_self(), &size) == KERN_SUCCESS, size > 0 {
            return UInt64(size)
        }
        return 16_384 // Apple Silicon default
    }()

    static func sysctlInt32(_ name: String) -> Int32? {
        var value: Int32 = 0
        var size = MemoryLayout<Int32>.size
        guard sysctlbyname(name, &value, &size, nil, 0) == 0 else { return nil }
        return value
    }

    static func snapshot() -> MemorySnapshot {
        var snap = MemorySnapshot()
        snap.total = ProcessInfo.processInfo.physicalMemory

        // Page counts
        var stats = vm_statistics64()
        var count = mach_msg_type_number_t(
            MemoryLayout<vm_statistics64_data_t>.stride / MemoryLayout<integer_t>.stride)
        let kr = withUnsafeMutablePointer(to: &stats) { ptr in
            ptr.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                host_statistics64(host, HOST_VM_INFO64, $0, &count)
            }
        }
        if kr == KERN_SUCCESS {
            let page = pageSize
            let anonPages = UInt64(stats.internal_page_count)
            let purgeablePages = UInt64(stats.purgeable_count)
            let filePages = UInt64(stats.external_page_count)
            snap.app = (anonPages > purgeablePages ? anonPages - purgeablePages : 0) * page
            snap.wired = UInt64(stats.wire_count) * page
            snap.compressed = UInt64(stats.compressor_page_count) * page
            snap.cached = (filePages + purgeablePages) * page
        }

        // Swap
        var swap = xsw_usage()
        var swapSize = MemoryLayout<xsw_usage>.size
        if sysctlbyname("vm.swapusage", &swap, &swapSize, nil, 0) == 0 {
            snap.swapUsed = swap.xsu_used
            snap.swapTotal = swap.xsu_total
        }

        // Pressure level as the kernel sees it (1 = normal, 2 = warn, 4 = critical)
        if let raw = sysctlInt32("kern.memorystatus_vm_pressure_level"),
           let level = PressureLevel(rawValue: Int(raw)) {
            snap.level = level
        }

        // Pressure percentage: the kernel reports the share of memory still
        // available (what `memory_pressure` prints as "free percentage").
        if let freePct = sysctlInt32("kern.memorystatus_level") {
            snap.pressurePercent = Double(max(0, min(100, 100 - Int(freePct))))
        } else if snap.total > 0 {
            snap.pressurePercent = Double(snap.used) / Double(snap.total) * 100
        }
        return snap
    }

    static func topProcesses(limit: Int) -> [ProcessMemory] {
        let estimate = proc_listallpids(nil, 0)
        guard estimate > 0 else { return [] }
        var pids = [pid_t](repeating: 0, count: Int(estimate) + 64)
        let found = pids.withUnsafeMutableBufferPointer { buf -> Int32 in
            proc_listallpids(buf.baseAddress, Int32(buf.count * MemoryLayout<pid_t>.size))
        }
        guard found > 0 else { return [] }

        var apps: [pid_t: NSRunningApplication] = [:]
        for app in NSWorkspace.shared.runningApplications {
            apps[app.processIdentifier] = app
        }

        var results: [(pid_t, UInt64)] = []
        results.reserveCapacity(Int(found))
        for pid in pids.prefix(Int(found)) where pid > 0 {
            var info = rusage_info_v4()
            let r = withUnsafeMutablePointer(to: &info) { ptr in
                ptr.withMemoryRebound(to: rusage_info_t?.self, capacity: 1) {
                    proc_pid_rusage(pid, RUSAGE_INFO_V4, $0)
                }
            }
            if r == 0 { results.append((pid, info.ri_phys_footprint)) }
        }
        results.sort { $0.1 > $1.1 }

        return results.prefix(limit).map { pid, bytes in
            let app = apps[pid]
            let path = ProcessInspector.path(pid)
            // Full file name avoids the 32-character truncation of proc_name.
            let name = app?.localizedName
                ?? path.map { ($0 as NSString).lastPathComponent }
                ?? ProcessInspector.shortName(pid)
                ?? "pid \(pid)"
            var icon = app?.icon
            if icon == nil, let path, let bundle = ProcessInspector.appBundlePath(for: path) {
                icon = NSWorkspace.shared.icon(forFile: bundle)
            }
            return ProcessMemory(id: pid, name: name, bytes: bytes, icon: icon)
        }
    }
}

// MARK: - Monitor

final class MemoryMonitor: ObservableObject {
    static let maxHistory = 300          // 10 minutes at 2 s per sample
    static let interval: TimeInterval = 2

    @Published private(set) var current = MemorySnapshot()
    @Published private(set) var history: [HistorySample] = []
    @Published private(set) var topProcesses: [ProcessMemory] = []

    var onUpdate: ((MemorySnapshot, PressureLevel?) -> Void)?
    var detailed = false { didSet { if detailed { refreshProcesses() } } }

    private var timer: Timer?
    private var pressureSource: DispatchSourceMemoryPressure?
    private var lastLevel: PressureLevel?

    func start() {
        sample()
        let t = Timer(timeInterval: Self.interval, repeats: true) { [weak self] _ in self?.sample() }
        RunLoop.main.add(t, forMode: .common)
        timer = t

        // React instantly when the kernel announces a pressure change.
        let source = DispatchSource.makeMemoryPressureSource(
            eventMask: [.normal, .warning, .critical], queue: .main)
        source.setEventHandler { [weak self] in self?.sample() }
        source.resume()
        pressureSource = source
    }

    func sample() {
        let snap = MemoryReader.snapshot()
        current = snap
        history.append(HistorySample(percent: snap.pressurePercent, level: snap.level))
        if history.count > Self.maxHistory {
            history.removeFirst(history.count - Self.maxHistory)
        }
        if detailed { refreshProcesses() }
        let previous = lastLevel
        lastLevel = snap.level
        onUpdate?(snap, previous)
    }

    private func refreshProcesses() {
        topProcesses = MemoryReader.topProcesses(limit: 6)
    }
}

// MARK: - Settings

final class AppSettings: ObservableObject {
    @Published var showPercent: Bool {
        didSet {
            UserDefaults.standard.set(showPercent, forKey: Keys.showPercent)
            onChange?()
        }
    }

    @Published var notifyOnPressure: Bool {
        didSet {
            UserDefaults.standard.set(notifyOnPressure, forKey: Keys.notify)
            if notifyOnPressure {
                UNUserNotificationCenter.current()
                    .requestAuthorization(options: [.alert, .sound]) { _, _ in }
            }
        }
    }

    var launchAtLogin: Bool {
        get { SMAppService.mainApp.status == .enabled }
        set {
            objectWillChange.send()
            do {
                if newValue {
                    try SMAppService.mainApp.register()
                } else {
                    try SMAppService.mainApp.unregister()
                }
            } catch {
                NSLog("Memory Pressure: launch at login change failed: \(error)")
            }
        }
    }

    var onChange: (() -> Void)?

    private enum Keys {
        static let showPercent = "showPercent"
        static let notify = "notifyOnPressure"
    }

    init() {
        let d = UserDefaults.standard
        d.register(defaults: [Keys.showPercent: true, Keys.notify: false])
        showPercent = d.bool(forKey: Keys.showPercent)
        notifyOnPressure = d.bool(forKey: Keys.notify)
    }
}

// MARK: - Formatting

func formatBytes(_ bytes: UInt64) -> String {
    let gb = Double(bytes) / 1_073_741_824
    if gb >= 10 { return String(format: "%.1f GB", gb) }
    if gb >= 1 { return String(format: "%.2f GB", gb) }
    return String(format: "%.0f MB", Double(bytes) / 1_048_576)
}

// MARK: - Views

struct Segment: Identifiable {
    let id: String
    let color: Color
    let bytes: UInt64
}

struct PopoverView: View {
    @ObservedObject var monitor: MemoryMonitor
    @ObservedObject var settings: AppSettings

    private var snap: MemorySnapshot { monitor.current }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            header
            historyChart
            Divider()
            breakdown
            Divider()
            processes
            Divider()
            footer
        }
        .padding(16)
        .frame(width: 340)
    }

    // Header: big number + level
    private var header: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .firstTextBaseline) {
                Text("Memory Pressure")
                    .font(.headline)
                Spacer()
                Text(snap.level.title)
                    .font(.caption.weight(.semibold))
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(Capsule().fill(snap.level.color.opacity(0.25)))
                    .overlay(Capsule().stroke(snap.level.color, lineWidth: 1))
            }
            HStack(alignment: .firstTextBaseline, spacing: 4) {
                Text("\(Int(snap.pressurePercent.rounded()))")
                    .font(.system(size: 40, weight: .semibold, design: .rounded))
                    .monospacedDigit()
                    .foregroundColor(snap.level.color)
                Text("%")
                    .font(.title3.weight(.medium))
                    .foregroundColor(.secondary)
                Spacer()
            }
            Text(snap.level.explanation)
                .font(.callout)
                .foregroundColor(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    // Activity-Monitor-style bar history
    private var historyChart: some View {
        VStack(alignment: .leading, spacing: 4) {
            Canvas { ctx, size in
                for frac in [0.25, 0.5, 0.75] {
                    var line = Path()
                    let y = size.height * CGFloat(1 - frac)
                    line.move(to: CGPoint(x: 0, y: y))
                    line.addLine(to: CGPoint(x: size.width, y: y))
                    ctx.stroke(line, with: .color(.secondary.opacity(0.25)), lineWidth: 0.5)
                }
                let samples = monitor.history
                let barW = size.width / CGFloat(MemoryMonitor.maxHistory)
                let offset = CGFloat(MemoryMonitor.maxHistory - samples.count) * barW
                for (i, s) in samples.enumerated() {
                    let h = max(1, size.height * CGFloat(s.percent / 100))
                    let rect = CGRect(x: offset + CGFloat(i) * barW,
                                      y: size.height - h,
                                      width: max(barW, 1),
                                      height: h)
                    ctx.fill(Path(rect), with: .color(s.level.color))
                }
            }
            .frame(height: 72)
            .background(RoundedRectangle(cornerRadius: 6).fill(Color.primary.opacity(0.05)))
            .clipShape(RoundedRectangle(cornerRadius: 6))
            HStack {
                Text("10 min ago")
                Spacer()
                Text("now")
            }
            .font(.caption2)
            .foregroundColor(.secondary)
        }
    }

    // Stacked bar + legend
    private var breakdown: some View {
        let segments = [
            Segment(id: "App memory", color: .blue, bytes: snap.app),
            Segment(id: "Wired", color: .orange, bytes: snap.wired),
            Segment(id: "Compressed", color: .purple, bytes: snap.compressed),
            Segment(id: "Cached files", color: .teal, bytes: snap.cached),
            Segment(id: "Free", color: .secondary.opacity(0.25), bytes: snap.free),
        ]
        let total = max(snap.total, 1)

        return VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("Memory used")
                    .font(.subheadline.weight(.semibold))
                Spacer()
                Text("\(formatBytes(snap.used)) of \(formatBytes(snap.total))")
                    .font(.subheadline)
                    .monospacedDigit()
                    .foregroundColor(.secondary)
            }
            GeometryReader { geo in
                HStack(spacing: 0) {
                    ForEach(segments) { seg in
                        Rectangle()
                            .fill(seg.color)
                            .frame(width: geo.size.width * CGFloat(Double(seg.bytes) / Double(total)))
                    }
                }
            }
            .frame(height: 10)
            .clipShape(Capsule())

            VStack(spacing: 3) {
                ForEach(segments) { seg in
                    HStack(spacing: 6) {
                        RoundedRectangle(cornerRadius: 2)
                            .fill(seg.color)
                            .frame(width: 9, height: 9)
                        Text(seg.id)
                        Spacer()
                        Text(formatBytes(seg.bytes)).monospacedDigit()
                    }
                }
                HStack(spacing: 6) {
                    Image(systemName: "arrow.left.arrow.right")
                        .font(.system(size: 8, weight: .bold))
                        .frame(width: 9)
                        .foregroundColor(snap.swapUsed > 0 ? .orange : .secondary)
                    Text("Swap used")
                    Spacer()
                    Text(formatBytes(snap.swapUsed)).monospacedDigit()
                }
            }
            .font(.caption)
            .foregroundColor(.primary)
        }
    }

    @State private var expandedPID: pid_t?

    private var processes: some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack(alignment: .firstTextBaseline) {
                Text("Using the most memory")
                    .font(.subheadline.weight(.semibold))
                Spacer()
                Text("click for details")
                    .font(.caption2)
                    .foregroundColor(.secondary)
            }
            if monitor.topProcesses.isEmpty {
                Text("Loading…").font(.caption).foregroundColor(.secondary)
            }
            ForEach(monitor.topProcesses) { p in
                ProcessRow(process: p, isExpanded: expandedPID == p.id) {
                    expandedPID = (expandedPID == p.id) ? nil : p.id
                }
            }
        }
    }

    private var footer: some View {
        VStack(alignment: .leading, spacing: 6) {
            Toggle("Show percentage in menu bar", isOn: $settings.showPercent)
            Toggle("Alert me when pressure turns yellow or red", isOn: $settings.notifyOnPressure)
            Toggle("Open at login", isOn: Binding(
                get: { settings.launchAtLogin },
                set: { settings.launchAtLogin = $0 }))
            HStack {
                Button("Open Activity Monitor") {
                    if let url = NSWorkspace.shared.urlForApplication(
                        withBundleIdentifier: "com.apple.ActivityMonitor") {
                        NSWorkspace.shared.openApplication(at: url, configuration: .init())
                    }
                }
                Spacer()
                Button("Quit") { NSApp.terminate(nil) }
                    .keyboardShortcut("q")
            }
            .padding(.top, 4)
        }
        .toggleStyle(.checkbox)
        .font(.caption)
        .controlSize(.small)
    }
}

struct ProcessRow: View {
    let process: ProcessMemory
    let isExpanded: Bool
    let toggle: () -> Void

    @State private var details: ProcessDetails?
    @State private var confirmQuit = false
    @State private var quitMessage: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Button(action: toggle) {
                HStack(spacing: 6) {
                    Image(systemName: "chevron.right")
                        .font(.system(size: 8, weight: .bold))
                        .rotationEffect(.degrees(isExpanded ? 90 : 0))
                        .foregroundColor(.secondary)
                        .frame(width: 8)
                    if let icon = process.icon {
                        Image(nsImage: icon).resizable().frame(width: 16, height: 16)
                    } else {
                        Image(systemName: "terminal")
                            .font(.system(size: 10))
                            .frame(width: 16, height: 16)
                            .foregroundColor(.secondary)
                    }
                    Text(process.name).lineLimit(1).truncationMode(.middle)
                    Spacer()
                    Text(formatBytes(process.bytes)).monospacedDigit().foregroundColor(.secondary)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            if isExpanded {
                detailPanel
                    .onAppear {
                        details = ProcessInspector.details(for: process.id)
                        confirmQuit = false
                        quitMessage = nil
                    }
            }
        }
        .font(.caption)
    }

    @ViewBuilder
    private var detailPanel: some View {
        VStack(alignment: .leading, spacing: 7) {
            if let d = details {
                if let launcher = d.startedBy {
                    DetailLine(label: "Started by", value: launcher.name, icon: launcher.icon)
                }
                if let bundle = d.appBundleName {
                    DetailLine(label: "Part of app", value: bundle)
                }
                if !d.launchChain.isEmpty {
                    DetailLine(label: "Launch chain", value: "pid \(process.id) ← " + d.launchChain.joined(separator: " ← "))
                }
                if let path = d.executablePath {
                    DetailLine(label: "Program file", value: tildify(path), mono: true)
                }
                if let cwd = d.workingDirectory {
                    DetailLine(label: "Working folder", value: tildify(cwd), mono: true)
                }
                if !d.commandLine.isEmpty {
                    DetailLine(label: "Command", value: d.commandLine, mono: true, lines: 8)
                }
                HStack(spacing: 12) {
                    if let user = d.user { DetailLine(label: "User", value: user) }
                    if let start = d.startDate { DetailLine(label: "Running for", value: runningFor(since: start)) }
                }
                if d.executablePath == nil && d.commandLine.isEmpty {
                    Text("macOS won't share details for this process (it probably belongs to the system or another user).")
                        .foregroundColor(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                actions(d)
            } else {
                Text("Loading…").foregroundColor(.secondary)
            }
        }
        .padding(8)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 6).fill(Color.primary.opacity(0.06)))
        .padding(.leading, 14)
    }

    @ViewBuilder
    private func actions(_ d: ProcessDetails) -> some View {
        HStack(spacing: 6) {
            if let path = d.executablePath {
                Button("Show in Finder") {
                    NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: path)])
                }
            }
            if !d.commandLine.isEmpty {
                Button("Copy command") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(d.commandLine, forType: .string)
                }
            }
            Spacer()
            if confirmQuit {
                Button("Cancel") { confirmQuit = false }
                Button("Quit it") { quitProcess() }
                    .foregroundColor(.red)
            } else {
                Button("Quit…") { confirmQuit = true }
            }
        }
        .controlSize(.small)
        if let quitMessage {
            Text(quitMessage).foregroundColor(.secondary)
        }
    }

    private func quitProcess() {
        confirmQuit = false
        if kill(process.id, SIGTERM) == 0 {
            quitMessage = "Asked \(process.name) to quit. It will vanish from the list once it exits."
        } else if errno == EPERM {
            quitMessage = "macOS didn't allow that: the process belongs to another user or the system."
        } else {
            quitMessage = "Couldn't quit it (error \(errno))."
        }
    }

    private func runningFor(since start: Date) -> String {
        let f = DateComponentsFormatter()
        f.unitsStyle = .abbreviated
        f.allowedUnits = [.day, .hour, .minute, .second]
        f.maximumUnitCount = 2
        return f.string(from: start, to: Date()) ?? "—"
    }
}

struct DetailLine: View {
    let label: String
    let value: String
    var icon: NSImage? = nil
    var mono = false
    var lines = 3

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label.uppercased())
                .font(.system(size: 9, weight: .semibold))
                .foregroundColor(.secondary)
            HStack(alignment: .top, spacing: 4) {
                if let icon {
                    Image(nsImage: icon).resizable().frame(width: 14, height: 14)
                }
                Text(value)
                    .font(mono ? .system(size: 10.5, design: .monospaced) : .caption)
                    .lineLimit(lines)
                    .truncationMode(.middle)
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }
}

// MARK: - App delegate / menu bar

final class AppDelegate: NSObject, NSApplicationDelegate, NSPopoverDelegate, UNUserNotificationCenterDelegate {
    private let monitor = MemoryMonitor()
    private let settings = AppSettings()
    private var statusItem: NSStatusItem!
    private let popover = NSPopover()

    func applicationDidFinishLaunching(_ notification: Notification) {
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        if let button = statusItem.button {
            button.target = self
            button.action = #selector(togglePopover(_:))
            button.imagePosition = .imageLeading
        }

        let hosting = NSHostingController(rootView: PopoverView(monitor: monitor, settings: settings))
        hosting.sizingOptions = .preferredContentSize
        popover.contentViewController = hosting
        popover.behavior = .transient
        popover.animates = true
        popover.delegate = self

        UNUserNotificationCenter.current().delegate = self

        settings.onChange = { [weak self] in
            guard let self else { return }
            self.updateStatusItem(self.monitor.current)
        }
        monitor.onUpdate = { [weak self] snap, previous in
            self?.updateStatusItem(snap)
            self?.maybeNotify(snap, previous: previous)
        }
        monitor.start()
    }

    @objc private func togglePopover(_ sender: Any?) {
        guard let button = statusItem.button else { return }
        if popover.isShown {
            popover.performClose(sender)
        } else {
            monitor.detailed = true
            popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
            popover.contentViewController?.view.window?.makeKey()
            NSApp.activate(ignoringOtherApps: true)
        }
    }

    func popoverDidClose(_ notification: Notification) {
        monitor.detailed = false
    }

    private func updateStatusItem(_ snap: MemorySnapshot) {
        guard let button = statusItem.button else { return }
        button.image = Self.gaugeImage(percent: snap.pressurePercent, color: snap.level.nsColor)
        if settings.showPercent {
            button.attributedTitle = NSAttributedString(
                string: " \(Int(snap.pressurePercent.rounded()))%",
                attributes: [.font: NSFont.monospacedDigitSystemFont(ofSize: 12, weight: .medium)])
        } else {
            button.title = ""
        }
        button.toolTip = "Memory pressure: \(snap.level.title) (\(Int(snap.pressurePercent.rounded()))%)\n"
            + "Used \(formatBytes(snap.used)) of \(formatBytes(snap.total)), swap \(formatBytes(snap.swapUsed))"
    }

    private func maybeNotify(_ snap: MemorySnapshot, previous: PressureLevel?) {
        guard settings.notifyOnPressure,
              let previous,
              snap.level.rawValue > previous.rawValue else { return }
        let content = UNMutableNotificationContent()
        content.title = "Memory pressure is \(snap.level.title.lowercased())"
        content.body = snap.level.explanation
        content.sound = snap.level == .critical ? .default : nil
        let request = UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil)
        UNUserNotificationCenter.current().add(request)
    }

    func userNotificationCenter(_ center: UNUserNotificationCenter,
                                willPresent notification: UNNotification,
                                withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void) {
        completionHandler([.banner, .sound])
    }

    /// A small vertical battery-style gauge, filled to the pressure level.
    static func gaugeImage(percent: Double, color: NSColor) -> NSImage {
        let image = NSImage(size: NSSize(width: 9, height: 16), flipped: false) { _ in
            let outer = NSRect(x: 0.5, y: 1.5, width: 8, height: 13)
            let frame = NSBezierPath(roundedRect: outer, xRadius: 2.5, yRadius: 2.5)
            frame.lineWidth = 1
            NSColor.labelColor.withAlphaComponent(0.6).setStroke()
            frame.stroke()

            let inner = outer.insetBy(dx: 1.75, dy: 1.75)
            let fraction = CGFloat(min(max(percent, 0), 100) / 100)
            let height = max(1.5, inner.height * fraction)
            color.setFill()
            NSBezierPath(roundedRect: NSRect(x: inner.minX, y: inner.minY, width: inner.width, height: height),
                         xRadius: 1, yRadius: 1).fill()
            return true
        }
        image.isTemplate = false
        return image
    }
}

// MARK: - Entry point

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.setActivationPolicy(.accessory)
app.run()
