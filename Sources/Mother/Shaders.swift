/// Metal source, compiled at launch. Move it to a .metal file once the project is built with full Xcode.
enum Shaders {
    static let source = #"""
#include <metal_stdlib>
using namespace metal;

// Must match Quad and Uniforms in Renderer.swift.
struct Quad {
    float4 rect;
    float4 color;
    uint4 info;        // glyph or shape, font or variant, two floats that depend on the shape
};
struct Uniforms {
    float4 view;       // width, height, pixels per point, -
    uint4 atlas;       // columns, rows
};
struct Varying {
    float4 position [[position]];
    float2 uv;
    float2 local;
    float4 color [[flat]];
    float4 shape [[flat]];   // size, two floats
    uint2 kind [[flat]];
};

constexpr sampler smooth(filter::linear, address::clamp_to_edge);

vertex Varying quadVertex(uint vid [[vertex_id]], uint iid [[instance_id]],
                          constant Quad *quads [[buffer(0)]], constant Uniforms &u [[buffer(1)]]) {
    constant Quad &q = quads[iid];
    float2 k = float2(vid & 1, vid >> 1);
    float2 p = q.rect.xy + k * q.rect.zw;
    Varying out;
    out.position = float4(p.x / u.view.x * 2 - 1, 1 - p.y / u.view.y * 2, 0, 1);
    out.uv = (float2(q.info.x % u.atlas.x, q.info.x / u.atlas.x) + k) / float2(u.atlas.xy);
    out.local = k * q.rect.zw;
    out.color = float4(q.color.rgb * q.color.a, q.color.a);
    out.shape = float4(q.rect.zw, as_type<float2>(q.info.zw));
    out.kind = q.info.xy;
    return out;
}

fragment float4 quadFragment(Varying in [[stage_in]], constant Uniforms &u [[buffer(1)]],
                             array<texture2d<float>, 3> fonts [[texture(0)]]) {
    float scale = u.view.z;
    float2 size = in.shape.xy;

    if (in.kind.x == 0xFFFF) {                 // Surface: corner radius, line width (0 is filled)
        float radius = in.shape.z, width = in.shape.w;
        float2 q = abs(in.local - size / 2) - (size / 2 - radius);
        float d = length(max(q, 0)) + min(max(q.x, q.y), 0.0) - radius;
        if (width > 0) d = abs(d + width / 2) - width / 2;
        return in.color * saturate(0.5 - d * scale);
    }
    if (in.kind.x == 0xFFFE) {                 // Graph segment: height at the left and right edge
        float y = in.kind.y == 1 ? in.local.y : size.y - in.local.y;
        float top = mix(in.shape.z, in.shape.w, in.local.x / size.x);
        float slope = (in.shape.w - in.shape.z) / size.x;
        float d = (y - top) / sqrt(1 + slope * slope);
        float line = saturate(0.5 + (0.6 - abs(d)) * scale);
        float area = d < 0 ? 0.08 + 0.16 * y / size.y : 0.0;
        return in.color * max(line, area);
    }
    return in.color * fonts[min(in.kind.y, 2u)].sample(smooth, in.uv).r;
}
"""#
}
