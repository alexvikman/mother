import Darwin
import Foundation
import os

/// Prints frame rate, GPU time, CPU and memory once a second. Started with --stats.
final class Stats: Sendable {
    private struct Window { var frames = 0, gpu = 0.0 }
    private let window = OSAllocatedUnfairLock(initialState: Window())

    func frame(_ gpu: Double) { window.withLock { $0.frames += 1; $0.gpu += gpu } }

    func start() {
        Thread.detachNewThread { [self] in
            var lastCPU = Self.cpuSeconds(), last = Date()
            while true {
                Thread.sleep(forTimeInterval: 1)
                let w = window.withLock { state in defer { state = Window() }; return state }
                let cpu = Self.cpuSeconds(), now = Date(), elapsed = now.timeIntervalSince(last)
                let line = String(format: "%.0f  fps %5.1f  gpu %5.2f ms  cpu %5.1f %%  memory %5.1f MB\n",
                                  now.timeIntervalSince1970, Double(w.frames) / elapsed, w.gpu / Double(max(w.frames, 1)),
                                  (cpu - lastCPU) / elapsed * 100, Self.footprint() / 1_048_576)
                FileHandle.standardError.write(Data(line.utf8))
                lastCPU = cpu; last = now
            }
        }
    }

    private static func cpuSeconds() -> Double {
        var u = rusage()
        getrusage(RUSAGE_SELF, &u)
        return Double(u.ru_utime.tv_sec + u.ru_stime.tv_sec) + Double(u.ru_utime.tv_usec + u.ru_stime.tv_usec) / 1e6
    }

    /// The same number Activity Monitor shows.
    private static func footprint() -> Double {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<natural_t>.size)
        let result = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count)
            }
        }
        return result == KERN_SUCCESS ? Double(info.phys_footprint) : 0
    }
}
