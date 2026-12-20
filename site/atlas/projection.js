// Globe geometry and continent mask adapted from IEEE-SB-Website/lib/ieeeNetwork.js.
const D2R = Math.PI / 180;

export function latLonToVec3(lat, lon) {
    const la = lat * D2R, lo = lon * D2R;
    const cl = Math.cos(la);
    return [cl * Math.cos(lo), Math.sin(la), cl * Math.sin(lo)];
}

export function project(v, yaw, pitch, R, cx, cy) {
    const cy_ = Math.cos(yaw), sy = Math.sin(yaw);
    let x = v[0] * cy_ + v[2] * sy;
    let z = -v[0] * sy + v[2] * cy_;
    const y = v[1];
    const cp = Math.cos(pitch), sp = Math.sin(pitch);
    const y2 = y * cp - z * sp;
    const z2 = y * sp + z * cp;
    // NOTE: screen-x is (cx − x·R), not (cx + x·R), so that increasing longitude
    // (east) renders to the RIGHT — i.e. a globe viewed from space, not mirrored.
    return { x: cx - x * R, y: cy - y2 * R, depth: z2, front: z2 > 0 };
}

const R2D = 180 / Math.PI;

/** Longitude currently facing the viewer, so the unrolled map stays centred on
 *  whatever you were looking at (and dragging still pans it). */
export function centerLonFromYaw(yaw) {
    return yaw * R2D + 90;
}

/** Equirectangular position, wrapped so points take the short way round. */
export function projectFlat(lat, lon, centerLon, mapW, mapH, cx, cy) {
    let d = lon - centerLon;
    d = ((d + 180) % 360 + 360) % 360 - 180;
    return { x: cx + (d / 180) * (mapW / 2), y: cy - (lat / 90) * (mapH / 2) };
}

/**
 * Blend orthographic (globe) → equirectangular (map).
 * `m` 0 = sphere, 1 = flat. Returns the usual projection fields plus `vis`:
 * points on the sphere's far side are hidden at m=0 and fade in as it unrolls,
 * which is what stops the back half from popping into view.
 */
export function projectMorph(v, lat, lon, yaw, pitch, R, cx, cy, m, centerLon, mapW, mapH) {
    const o = project(v, yaw, pitch, R, cx, cy);
    if (m <= 0.0005) return { x: o.x, y: o.y, depth: o.depth, front: o.front, vis: o.front ? 1 : 0 };

    const f = projectFlat(lat, lon, centerLon, mapW, mapH, cx, cy);
    const fade = Math.max(0, Math.min(1, (m - 0.12) / 0.55));
    return {
        x: o.x + (f.x - o.x) * m,
        y: o.y + (f.y - o.y) * m,
        // Depth drives brightness on the sphere; flatten it toward a uniform
        // mid value so the map lights evenly instead of keeping a fake limb.
        depth: o.depth * (1 - m) + 0.6 * m,
        front: o.front || m > 0.12,
        vis: o.front ? 1 : fade,
    };
}

const LAND_ANCHORS = [
    { lat: 82, s: [[-48, -20]] },
    { lat: 78, s: [[-110, -70], [-52, -18], [12, 28], [55, 110]] },
    { lat: 74, s: [[-150, -140], [-125, -70], [-50, -20], [12, 28], [52, 180]] },
    { lat: 70, s: [[-165, -65], [-50, -22], [8, 180]] },
    { lat: 66, s: [[-165, -60], [-50, -40], [-24, -13], [5, 180]] },
    { lat: 62, s: [[-165, -95], [-78, -55], [-8, 180]] },
    { lat: 58, s: [[-160, -92], [-80, -55], [-8, 180]] },
    { lat: 54, s: [[-135, -55], [-8, 172]] },
    { lat: 50, s: [[-128, -55], [-6, 168]] },
    { lat: 46, s: [[-125, -58], [-2, 150]] },
    { lat: 42, s: [[-124, -66], [-9, 150]] },
    { lat: 38, s: [[-123, -74], [-9, 145]] },
    { lat: 34, s: [[-120, -77], [-10, 122], [128, 140]] },
    { lat: 30, s: [[-116, -80], [-10, 60], [61, 122], [128, 132]] },
    { lat: 26, s: [[-112, -84], [-14, 58], [60, 90], [92, 122]] },       // India wide (w/ Pakistan)
    { lat: 22, s: [[-108, -86], [-16, 40], [42, 60], [68, 90], [92, 109], [110, 122]] }, // India 68–90
    { lat: 18, s: [[-100, -86], [-16, 44], [45, 58], [72, 85], [94, 109], [120, 125]] }, // India narrows
    { lat: 14, s: [[-92, -84], [-16, 48], [74, 82], [95, 109]] },        // Deccan
    { lat: 10, s: [[-85, -60], [-13, 49], [75, 81], [97, 118]] },        // Kerala/Tamil Nadu
    { lat: 6,  s: [[-80, -55], [-11, 47], [80, 82], [98, 119]] },        // India tip + Sri Lanka
    { lat: 2,  s: [[-78, -48], [6, 44], [95, 120]] },
    { lat: -2, s: [[-79, -45], [8, 42], [99, 135]] },
    { lat: -6, s: [[-78, -38], [11, 40], [100, 141]] },
    { lat: -10, s: [[-76, -35], [13, 40], [105, 150]] },
    { lat: -14, s: [[-72, -38], [12, 40], [43, 50], [113, 148]] },
    { lat: -18, s: [[-70, -40], [12, 38], [43, 50], [113, 152]] },
    { lat: -22, s: [[-71, -45], [14, 33], [43, 49], [113, 152]] },
    { lat: -26, s: [[-71, -49], [15, 33], [113, 153]] },
    { lat: -30, s: [[-72, -52], [16, 31], [115, 152]] },
    { lat: -34, s: [[-73, -57], [18, 27], [116, 151]] },
    { lat: -38, s: [[-74, -62], [140, 150], [173, 178]] },
    { lat: -42, s: [[-75, -66], [170, 176]] },
    { lat: -46, s: [[-75, -70], [166, 171]] },
    { lat: -50, s: [[-74, -69]] },
    { lat: -54, s: [[-72, -67]] },
];

export function isLand(lat, lon) {
    if (lat > 84 || lat < -58) return false;
    let best = LAND_ANCHORS[0], bd = Infinity;
    for (let i = 0; i < LAND_ANCHORS.length; i++) {
        const d = Math.abs(LAND_ANCHORS[i].lat - lat);
        if (d < bd) { bd = d; best = LAND_ANCHORS[i]; }
    }
    const spans = best.s;
    for (let k = 0; k < spans.length; k++) {
        if (lon >= spans[k][0] && lon <= spans[k][1]) return true;
    }
    return false;
}
