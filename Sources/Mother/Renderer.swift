import AppKit
import Metal
import simd

// Shared with Shaders.swift. Only SIMD types, so the layouts agree.

struct Quad {
    var rect: SIMD4<Float>
    var color: SIMD4<Float>
    var info: SIMD4<UInt32>
}

struct Uniforms {
    var view: SIMD4<Float>
    var atlas: SIMD4<UInt32>
}

/// Draws the canvas in a single pass, straight to the screen.
@MainActor
final class Renderer {
    static let framesInFlight = 2
    static let maxQuads = 32768

    let device: MTLDevice
    let queue: MTLCommandQueue
    var fonts: [FontMetrics] { atlases.map(\.metrics) }
    private let atlases: [GlyphAtlas]
    private let scale: Float
    private let pipeline: MTLRenderPipelineState
    private let buffers: [MTLBuffer]
    private let available = DispatchSemaphore(value: framesInFlight)
    private var frameIndex = 0

    init(scale: CGFloat, outputFormat: MTLPixelFormat) throws {
        guard let device = MTLCreateSystemDefaultDevice(), let queue = device.makeCommandQueue() else {
            throw RendererError.noMetal
        }
        self.device = device
        self.queue = queue
        self.scale = Float(scale)
        atlases = Face.allCases.map {
            // Figures of equal width keep numbers still while they change.
            let font: NSFont = switch $0 {
            case .body: .monospacedDigitSystemFont(ofSize: 12 * scale, weight: .regular)
            case .strong: .monospacedDigitSystemFont(ofSize: 12 * scale, weight: .semibold)
            case .title: .monospacedDigitSystemFont(ofSize: 20 * scale, weight: .semibold)
            }
            return GlyphAtlas(device: device, font: font, scale: scale)
        }

        let library = try device.makeLibrary(source: Shaders.source, options: nil)
        let d = MTLRenderPipelineDescriptor()
        d.vertexFunction = library.makeFunction(name: "quadVertex")
        d.fragmentFunction = library.makeFunction(name: "quadFragment")
        let target = d.colorAttachments[0]!
        target.pixelFormat = outputFormat
        target.isBlendingEnabled = true
        target.sourceRGBBlendFactor = .one
        target.destinationRGBBlendFactor = .oneMinusSourceAlpha
        target.sourceAlphaBlendFactor = .one
        target.destinationAlphaBlendFactor = .oneMinusSourceAlpha
        pipeline = try device.makeRenderPipelineState(descriptor: d)

        buffers = try (0..<Self.framesInFlight).map { _ in
            guard let b = device.makeBuffer(length: Self.maxQuads * MemoryLayout<Quad>.stride, options: .storageModeShared) else {
                throw RendererError.outOfMemory
            }
            return b
        }
    }

    /// Encodes a whole frame. The caller presents and commits.
    func encode(_ model: Monitor, into output: MTLTexture, commands: MTLCommandBuffer) {
        available.wait()
        let semaphore = available
        commands.addCompletedHandler { _ in semaphore.signal() }
        frameIndex = (frameIndex + 1) % Self.framesInFlight
        let buffer = buffers[frameIndex]
        let count = min(model.canvas.quads.count, Self.maxQuads)
        model.canvas.quads.withUnsafeBytes {
            if let source = $0.baseAddress {
                buffer.contents().copyMemory(from: source, byteCount: count * MemoryLayout<Quad>.stride)
            }
        }

        let pass = MTLRenderPassDescriptor()
        let background = SIMD3<Double>(Palette.background)
        pass.colorAttachments[0].texture = output
        pass.colorAttachments[0].loadAction = .clear
        pass.colorAttachments[0].clearColor = MTLClearColor(red: background.x, green: background.y, blue: background.z, alpha: 1)
        pass.colorAttachments[0].storeAction = .store
        guard let encoder = commands.makeRenderCommandEncoder(descriptor: pass) else { return }
        if count > 0 {
            var uniforms = Uniforms(view: SIMD4(model.size.x, model.size.y, scale, 0),
                                    atlas: SIMD4(UInt32(GlyphAtlas.columns), UInt32(GlyphAtlas.rows), 0, 0))
            encoder.setRenderPipelineState(pipeline)
            encoder.setVertexBuffer(buffer, offset: 0, index: 0)
            encoder.setVertexBytes(&uniforms, length: MemoryLayout<Uniforms>.stride, index: 1)
            encoder.setFragmentBytes(&uniforms, length: MemoryLayout<Uniforms>.stride, index: 1)
            encoder.setFragmentTextures(atlases.map(\.texture), range: 0..<atlases.count)
            encoder.drawPrimitives(type: .triangleStrip, vertexStart: 0, vertexCount: 4, instanceCount: count)
        }
        encoder.endEncoding()
    }
}

enum RendererError: Error, CustomStringConvertible {
    case noMetal, outOfMemory
    var description: String {
        switch self {
        case .noMetal: "This Mac has no usable Metal device."
        case .outOfMemory: "Could not allocate graphics memory."
        }
    }
}
