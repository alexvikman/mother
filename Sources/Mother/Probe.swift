import AppKit
import Darwin
import Foundation
import Metal
import MotherCapture
import MotherCore

/// Headless IPC loopback, pipeline throughput, Metal render benchmark, and memory soak probe
/// (`Mother --probe [--mode=all|loopback|pipeline|render|soak|docker] [--news-in=PATH] [--expect-docker] [--json-out=PATH]`).
@MainActor
enum Probe {
    private enum Mode: String {
        case all, loopback, pipeline, render, soak, docker
    }

    static func run(_ arguments: [String]) -> Int32 {
        guard Headless.isAllowed else {
            FileHandle.standardError.write(Data("Mother.app does not run headless probes on live traffic. Use .build/debug/Mother.\n".utf8))
            return 2
        }

        func value(_ name: String) -> String? {
            if let direct = arguments.first(where: { $0.hasPrefix(name + "=") }) {
                return String(direct.dropFirst(name.count + 1))
            }
            return arguments.firstIndex(of: name).flatMap { arguments.indices.contains($0 + 1) ? arguments[$0 + 1] : nil }
        }

        let modeRaw = value("--mode") ?? "all"
        guard let mode = Mode(rawValue: modeRaw) else {
            FileHandle.standardError.write(Data("Unknown --mode: \(modeRaw). Expected all|loopback|pipeline|render|soak|docker.\n".utf8))
            return 2
        }
        let newsIn = value("--news-in")
        let jsonOut = value("--json-out")
        let expectDocker = arguments.contains("--expect-docker") || mode == .docker
        let seconds = Double(value("--seconds") ?? "") ?? 10

        print("=== Mother Swift Headless Probe ===")
        print("Mode: \(mode.rawValue) | News: \(newsIn ?? "none") | Expect-Docker: \(expectDocker)")

        var reports: [ProbePhaseReport] = []

        if mode == .all || mode == .loopback {
            reports.append(ProbeLoopback.runPacketEngineLoopback())
            reports.append(ProbeLoopback.runSystemSocketsLoopback())
            reports.append(ProbeLoopback.runInquiryDeskLoopback())
            reports.append(ProbeLoopback.runMCPServerLoopback())
            reports.append(ProbeLoopback.runArchiveStressLoopback())
        }

        if mode == .all || mode == .pipeline || mode == .docker {
            reports.append(ProbeLoopback.runPipelineAndNewsReplay(newsPath: newsIn, expectDocker: expectDocker))
        }

        if mode == .all || mode == .render {
            reports.append(runRenderAndLayoutPhase(seconds: seconds))
        }

        if mode == .soak {
            reports.append(runMonitorSoakPhase(seconds: max(seconds, 60)))
        }

        for r in reports {
            print("\n[\(r.passed ? "PASS" : "FAIL")] \(r.phase) (\(r.elapsedMs) ms)")
            for d in r.diagnostics { print("  \(d)") }
            for f in r.failures { print("  FAIL: \(f)") }
        }

        let allPassed = reports.allSatisfy(\.passed)
        if let jsonOut {
            writeJSON(reports: reports, allPassed: allPassed, mode: mode.rawValue, to: jsonOut)
        }

        print("\n=== Swift Probe Verdict ===")
        if allPassed {
            print("  PASS: all \(reports.count) Swift probe phases succeeded")
            return 0
        }
        for r in reports {
            for f in r.failures { print("  FAIL [\(r.phase)]: \(f)") }
        }
        return 1
    }

    private static func runRenderAndLayoutPhase(seconds: Double) -> ProbePhaseReport {
        let t0 = ContinuousClock.now
        var diagnostics: [String] = []
        var failures: [String] = []
        var metrics: [String: String] = [:]

        do {
            let size = SIMD2<Float>(1512, 945)
            let scale: Float = 2
            let renderer = try Renderer(scale: CGFloat(scale), outputFormat: .bgra8Unorm)
            let model = Monitor(size: size, fonts: renderer.fonts, simulated: true)
            let steps = Int(seconds * 60)
            for _ in 0..<steps { model.simulate(1 / 60) }
            model.rebuild()

            let desc = MTLTextureDescriptor.texture2DDescriptor(
                pixelFormat: .bgra8Unorm, width: Int(size.x * scale), height: Int(size.y * scale), mipmapped: false)
            desc.usage = .renderTarget
            desc.storageMode = .shared
            guard let target = renderer.device.makeTexture(descriptor: desc) else {
                throw RendererError.outOfMemory
            }

            var gpuTimes: [Double] = []
            gpuTimes.reserveCapacity(60)
            for _ in 0..<60 {
                guard let commands = renderer.queue.makeCommandBuffer() else { throw RendererError.noMetal }
                renderer.encode(model, into: target, commands: commands)
                commands.commit()
                commands.waitUntilCompleted()
                if let err = commands.error { throw err }
                gpuTimes.append((commands.gpuEndTime - commands.gpuStartTime) * 1000)
            }
            gpuTimes.sort()

            var layoutTimes: [Double] = []
            layoutTimes.reserveCapacity(60)
            for _ in 0..<60 {
                model.simulate(model.step)
                let start = ContinuousClock.now
                model.rebuild()
                layoutTimes.append((ContinuousClock.now - start) / .milliseconds(1))
            }
            layoutTimes.sort()

            let gpuP50 = gpuTimes[30], gpuP95 = gpuTimes[57]
            let layP50 = layoutTimes[30], layP95 = layoutTimes[57]
            let quads = model.canvas.quads.count
            metrics = [
                "gpu_p50_ms": String(format: "%.2f", gpuP50),
                "gpu_p95_ms": String(format: "%.2f", gpuP95),
                "layout_p50_ms": String(format: "%.2f", layP50),
                "layout_p95_ms": String(format: "%.2f", layP95),
                "quads": "\(quads)",
                "history_count": "\(model.tracker.history.count)",
            ]
            if quads == 0 {
                failures.append("Metal renderer produced 0 quads")
            }
            if layP95 > 50.0 {
                failures.append(String(format: "Monitor layout p95 regression: %.2f ms (> 50 ms)", layP95))
            }
            if failures.isEmpty {
                diagnostics.append(String(format: "OK: GPU p50=%.2f ms p95=%.2f ms (%d quads), Layout p50=%.2f ms p95=%.2f ms", gpuP50, gpuP95, quads, layP50, layP95))
            }
        } catch {
            failures.append("Metal render/layout probe failed: \(error)")
        }

        let elapsed = Int(((ContinuousClock.now - t0) / .milliseconds(1)).rounded())
        return ProbePhaseReport(phase: "render_and_layout_perf", passed: failures.isEmpty, elapsedMs: elapsed, metrics: metrics, diagnostics: diagnostics, failures: failures)
    }

    private static func runMonitorSoakPhase(seconds: Double) -> ProbePhaseReport {
        let t0 = ContinuousClock.now
        var diagnostics: [String] = []
        var failures: [String] = []
        var metrics: [String: String] = [:]

        let rssBefore = currentRSSBytes()
        do {
            let renderer = try Renderer(scale: 1, outputFormat: .bgra8Unorm)
            let model = Monitor(size: SIMD2(1512, 945), fonts: renderer.fonts, simulated: true)
            let ticks = Int(seconds * 10)
            var maxLayoutMs = 0.0
            for i in 0..<ticks {
                model.simulate(0.1)
                if i % 10 == 0 {
                    let s = ContinuousClock.now
                    model.rebuild()
                    maxLayoutMs = max(maxLayoutMs, (ContinuousClock.now - s) / .milliseconds(1))
                }
            }
            let rssAfter = currentRSSBytes()
            let deltaMB = Double(rssAfter > rssBefore ? rssAfter - rssBefore : 0) / (1024 * 1024)
            metrics = [
                "simulated_seconds": String(format: "%.0f", seconds),
                "max_layout_ms": String(format: "%.2f", maxLayoutMs),
                "rss_delta_mb": String(format: "%.2f", deltaMB),
                "history_count": "\(model.tracker.history.count)",
            ]
            if deltaMB > 128.0 {
                failures.append(String(format: "Monitor soak RSS grew by %.2f MiB (> 128 MiB)", deltaMB))
            }
            if failures.isEmpty {
                diagnostics.append(String(format: "OK: %.0fs accelerated soak completed (max layout %.2f ms, RSS delta %.2f MiB, history %d)", seconds, maxLayoutMs, deltaMB, model.tracker.history.count))
            }
        } catch {
            failures.append("Monitor soak failed: \(error)")
        }

        let elapsed = Int(((ContinuousClock.now - t0) / .milliseconds(1)).rounded())
        return ProbePhaseReport(phase: "monitor_soak", passed: failures.isEmpty, elapsedMs: elapsed, metrics: metrics, diagnostics: diagnostics, failures: failures)
    }

    private static func currentRSSBytes() -> UInt64 {
        var usage = rusage()
        guard getrusage(RUSAGE_SELF, &usage) == 0 else { return 0 }
        return UInt64(max(usage.ru_maxrss, 0))
    }

    private static func writeJSON(reports: [ProbePhaseReport], allPassed: Bool, mode: String, to path: String) {
        let payload: [String: Any] = [
            "mode": mode,
            "all_passed": allPassed,
            "phases": reports.map { r in
                [
                    "phase": r.phase,
                    "passed": r.passed,
                    "elapsed_ms": r.elapsedMs,
                    "metrics": r.metrics,
                    "diagnostics": r.diagnostics,
                    "failures": r.failures,
                ] as [String: Any]
            },
        ]
        do {
            let url = URL(filePath: path)
            try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            let data = try JSONSerialization.data(withJSONObject: payload, options: [.prettyPrinted, .sortedKeys])
            try data.write(to: url, options: .atomic)
            print("\nSaved Swift probe JSON report: \(path)")
        } catch {
            FileHandle.standardError.write(Data("Failed to write Swift probe JSON report: \(error)\n".utf8))
        }
    }
}
