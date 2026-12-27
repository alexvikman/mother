import Testing
@testable import MotherCapture

@Suite struct LoopbackProbeTests {
    @Test func packetEngineLoopbackPasses() {
        let report = ProbeLoopback.runPacketEngineLoopback()
        #expect(report.passed, "\(report.failures.joined(separator: "; "))")
    }

    @Test func systemSocketsLoopbackPasses() {
        let report = ProbeLoopback.runSystemSocketsLoopback()
        #expect(report.passed, "\(report.failures.joined(separator: "; "))")
    }

    @Test func inquiryDeskLoopbackPasses() {
        let report = ProbeLoopback.runInquiryDeskLoopback()
        #expect(report.passed, "\(report.failures.joined(separator: "; "))")
    }

    @Test func mcpServerLoopbackPasses() {
        let report = ProbeLoopback.runMCPServerLoopback()
        #expect(report.passed, "\(report.failures.joined(separator: "; "))")
    }

    @Test func archiveStressAndCryptoPasses() {
        let report = ProbeLoopback.runArchiveStressLoopback()
        #expect(report.passed, "\(report.failures.joined(separator: "; "))")
    }

    @Test func pipelineStressPasses() {
        let report = ProbeLoopback.runPipelineAndNewsReplay()
        #expect(report.passed, "\(report.failures.joined(separator: "; "))")
    }
}
