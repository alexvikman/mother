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
    static let initialQuads = 32768
    static let maxQuads = 1_048_576

    let device: MTLDevice
    let queue: MTLCommandQueue
    var fonts: [FontMetrics] { atlases.map(\.metrics) }
    private var atlases: [GlyphAtlas]
    private var atlasTextures: [MTLTexture] = []
    private var scale: Float
    private let pipeline: MTLRenderPipelineState, library: MTLLibrary, outputFormat: MTLPixelFormat
    private var rain: (pipeline: MTLRenderPipelineState, letters: GlyphAtlas, count: Int)?
    private var tube: MTLRenderPipelineState?
    /// What the tube shows, before it is bent.
    private var picture: MTLTexture?
    /// How far the rain has fallen.
    var steps: UInt32 = 600
    private var buffers: [MTLBuffer]
    private var capacities: [Int]
    private let available = DispatchSemaphore(value: framesInFlight)
    private var frameIndex = 0

    init(scale: CGFloat, outputFormat: MTLPixelFormat) throws {
        guard let device = MTLCreateSystemDefaultDevice(), let queue = device.makeCommandQueue() else {
            throw RendererError.noMetal
        }
        self.device = device
        self.queue = queue
        self.scale = Float(scale)
        atlases = []
        self.outputFormat = outputFormat
        library = try device.makeLibrary(source: Shaders.source, options: nil)
        pipeline = try Self.pipeline(device, library, outputFormat, "quadVertex", "quadFragment")

        buffers = try (0..<Self.framesInFlight).map { _ in
            guard let b = device.makeBuffer(length: Self.initialQuads * MemoryLayout<Quad>.stride, options: .storageModeShared) else {
                throw RendererError.outOfMemory
            }
            return b
        }
        capacities = Array(repeating: Self.initialQuads, count: Self.framesInFlight)
        try use(Palette.theme)
    }

    private static func pipeline(_ device: MTLDevice, _ library: MTLLibrary, _ format: MTLPixelFormat, _ vertex: String, _ fragment: String) throws -> MTLRenderPipelineState {
        let d = MTLRenderPipelineDescriptor()
        d.vertexFunction = library.makeFunction(name: vertex)
        d.fragmentFunction = library.makeFunction(name: fragment)
        let target = d.colorAttachments[0]!
        target.pixelFormat = format
        target.isBlendingEnabled = true
        target.sourceRGBBlendFactor = .one
        target.destinationRGBBlendFactor = .oneMinusSourceAlpha
        target.sourceAlphaBlendFactor = .one
        target.destinationAlphaBlendFactor = .oneMinusSourceAlpha
        return try device.makeRenderPipelineState(descriptor: d)
    }

    /// Only makes what the theme needs. The default has nothing but the letters.
    func use(_ theme: Theme, scale new: CGFloat? = nil) throws {
        let points = new ?? CGFloat(scale)
        func whole(_ fragment: String) throws -> MTLRenderPipelineState { try Self.pipeline(device, library, outputFormat, "wholeVertex", fragment) }
        let newTube = theme == .muthur ? try whole("tubeFragment") : nil
        let signs = (0xFF66...0xFF9D).map { Character(UnicodeScalar($0)!) } + Array("0123456789:.=*+-<>")
        let newRain = theme == .matrix ? (try whole("rainFragment"), try GlyphAtlas(device: device, font: .monospacedSystemFont(ofSize: 13 * points, weight: .regular), scale: points, characters: signs, shifts: 1), signs.count) : nil
        atlases = try Face.allCases.map { try GlyphAtlas(device: device, font: theme.font($0, scale: points), scale: points, theme: theme) }
        atlasTextures = atlases.map(\.texture)
        (tube, rain, picture, scale) = (newTube, newRain, nil, Float(points))
    }

    /// Takes as much memory as the window, so it is not kept while nobody looks.
    func rest() { picture = nil }

    private func picture(like output: MTLTexture) -> MTLTexture? {
        if let picture, picture.width == output.width, picture.height == output.height { return picture }
        let d = MTLTextureDescriptor.texture2DDescriptor(pixelFormat: outputFormat, width: output.width, height: output.height, mipmapped: false)
        d.usage = [.renderTarget, .shaderRead]
        d.storageMode = .private
        picture = device.makeTexture(descriptor: d)
        return picture
    }

    /// Encodes a whole frame. The caller presents and commits.
    func encode(_ model: Monitor, into output: MTLTexture, commands: MTLCommandBuffer) {
        available.wait()
        let semaphore = available
        commands.addCompletedHandler { _ in semaphore.signal() }
        frameIndex = (frameIndex + 1) % Self.framesInFlight
        let needed = min(model.canvas.quads.count, Self.maxQuads)
        if needed > capacities[frameIndex] {
            var next = max(capacities[frameIndex], Self.initialQuads)
            while next < needed { next = min(next * 2, Self.maxQuads) }
            if let grown = device.makeBuffer(length: next * MemoryLayout<Quad>.stride, options: .storageModeShared) {
                buffers[frameIndex] = grown
                capacities[frameIndex] = next
            }
        }
        let buffer = buffers[frameIndex]
        let count = min(needed, capacities[frameIndex])
        model.canvas.quads.withUnsafeBytes {
            if let source = $0.baseAddress {
                buffer.contents().copyMemory(from: source, byteCount: count * MemoryLayout<Quad>.stride)
            }
        }

        let pass = MTLRenderPassDescriptor()
        let background = SIMD3<Double>(Palette.background)
        // Straight to the screen, unless it has to be bent first.
        let picture = tube == nil ? nil : picture(like: output)
        pass.colorAttachments[0].texture = picture ?? output
        pass.colorAttachments[0].loadAction = .clear
        pass.colorAttachments[0].clearColor = MTLClearColor(red: background.x, green: background.y, blue: background.z, alpha: 1)
        pass.colorAttachments[0].storeAction = .store
        guard let encoder = commands.makeRenderCommandEncoder(descriptor: pass) else { return }
        if let rain {
            var uniforms = Uniforms(view: SIMD4(model.size.x, model.size.y, scale, 0),
                                    atlas: SIMD4(UInt32(GlyphAtlas.columns), UInt32(GlyphAtlas.rows(rain.count)), steps, UInt32(rain.count)))
            var color = SIMD4(Palette.green, 1) * 0.22
            encoder.setRenderPipelineState(rain.pipeline)
            encoder.setFragmentBytes(&uniforms, length: MemoryLayout<Uniforms>.stride, index: 1)
            encoder.setFragmentBytes(&color, length: MemoryLayout<SIMD4<Float>>.stride, index: 2)
            encoder.setFragmentTexture(rain.letters.texture, index: 0)
            encoder.drawPrimitives(type: .triangle, vertexStart: 0, vertexCount: 3)
        }
        var uniforms = Uniforms(view: SIMD4(model.size.x, model.size.y, scale, 0),
                                atlas: SIMD4(UInt32(GlyphAtlas.columns), UInt32(GlyphAtlas.rows(Glyphs.all.count * GlyphAtlas.shifts)), 0, 0))
        if count > 0 {
            encoder.setRenderPipelineState(pipeline)
            encoder.setVertexBuffer(buffer, offset: 0, index: 0)
            encoder.setVertexBytes(&uniforms, length: MemoryLayout<Uniforms>.stride, index: 1)
            encoder.setFragmentBytes(&uniforms, length: MemoryLayout<Uniforms>.stride, index: 1)
            encoder.setFragmentTextures(atlasTextures, range: 0..<atlasTextures.count)
            encoder.drawPrimitives(type: .triangleStrip, vertexStart: 0, vertexCount: 4, instanceCount: count)
        }
        encoder.endEncoding()

        guard let tube, let picture else { return }
        let last = MTLRenderPassDescriptor()
        last.colorAttachments[0].texture = output
        last.colorAttachments[0].loadAction = .dontCare
        last.colorAttachments[0].storeAction = .store
        guard let encoder = commands.makeRenderCommandEncoder(descriptor: last) else { return }
        uniforms.view.w = Palette.theme.bend
        encoder.setRenderPipelineState(tube)
        encoder.setFragmentBytes(&uniforms, length: MemoryLayout<Uniforms>.stride, index: 1)
        encoder.setFragmentTexture(picture, index: 0)
        encoder.drawPrimitives(type: .triangle, vertexStart: 0, vertexCount: 3)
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
