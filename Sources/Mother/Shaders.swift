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
    float4 view;       // width, height, pixels per point, how much the tube bends
    uint4 atlas;       // columns, rows, steps that the rain has fallen, letters in it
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

// One triangle that covers everything.
vertex float4 wholeVertex(uint vid [[vertex_id]]) {
    return float4(vid == 1 ? 3 : -1, vid == 2 ? 3 : -1, 0, 1);
}

static uint scramble(uint n) {
    n = (n ^ 61) ^ (n >> 16); n *= 9; n ^= n >> 4; n *= 0x27d4eb2d;
    return n ^ (n >> 15);
}

// Behind all else, and so faint that what is in front can be read.
fragment float4 rainFragment(float4 position [[position]], constant Uniforms &u [[buffer(1)]], constant float4 &color [[buffer(2)]],
                             texture2d<float> letters [[texture(0)]]) {
    float2 cell = float2(letters.get_width() / u.atlas.x, letters.get_height() / u.atlas.y);
    uint2 at = uint2(position.xy / cell);
    float2 inside = fract(position.xy / cell);
    uint rows = uint(u.view.y * u.view.z / cell.y) + 1, chance = scramble(at.x + 1);
    // Each column has its own speed, length and start, and a pause before it begins again.
    uint speed = 2 + chance % 4, around = rows + 12 + (chance >> 4) % rows;
    uint head = (u.atlas.z * speed / 6 + (chance >> 9)) % around;
    uint behind = (head + around - at.y % around) % around;
    float strength = exp(-float(behind) / (5 + float((chance >> 17) % 12)));
    if (strength < 0.04) return 0;
    uint letter = scramble(at.x * 7919 + at.y * 104729 + (u.atlas.z + at.y * 5) / 24) % u.atlas.w;
    float2 uv = (float2(letter % u.atlas.x, letter / u.atlas.x) + inside) / float2(u.atlas.xy);
    return color * (letters.sample(smooth, uv).r * strength * (behind == 0 ? 1.8 : 1.0));
}

// The picture as on an old tube: bent a little, with light that spills over, lines, and corners that it does not quite reach.
fragment float4 tubeFragment(float4 position [[position]], constant Uniforms &u [[buffer(1)]], texture2d<float> picture [[texture(0)]]) {
    constexpr sampler dark(filter::linear, address::clamp_to_zero);
    float2 d = position.xy / u.view.z / u.view.xy - 0.5;
    float out = dot(d, d);
    d *= 1 + u.view.w * out;                   // The same as Theme.bend(_:_:), or clicks would miss
    float2 at = d + 0.5, point = 1 / u.view.xy;
    float3 color = picture.sample(dark, at).rgb;
    // The colours do not meet exactly near the edges.
    float2 apart = d * out * 1.6 * point;
    color.r = picture.sample(dark, at + apart).r;
    color.b = picture.sample(dark, at - apart).b;
    float3 spill = 0;
    for (int i = 0; i < 8; i++) {
        float angle = i * M_PI_F / 4;
        spill += picture.sample(dark, at + float2(cos(angle), sin(angle)) * (i % 2 ? 4.0 : 2.0) * point).rgb;
    }
    color += spill / 8 * 0.30;
    // Bright lines are wide and hide the gaps between them.
    float gap = 0.5 - 0.5 * cos(at.y * u.view.y * 2 * M_PI_F / 3);
    color *= 1 - gap * mix(0.26, 0.10, saturate(max(color.g, color.r)));
    color += float3(0.006, 0.022, 0.016) * (1 - 2 * out);
    color *= 1 - smoothstep(0.10, 0.60, out) * 0.45;
    // Round corners, and black outside.
    float2 q = abs(d) * u.view.xy - u.view.xy / 2 + 14;
    float edge = length(max(q, 0)) + min(max(q.x, q.y), 0.0) - 14;
    return float4(color * saturate(0.5 - edge), 1);
}
"""#
}
