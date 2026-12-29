//! Renderer-agnostic Space Lens layouts:
//! * Circle Packing (front-chain + enclosing circle, depth ≤ focus + 2)
//! * Squarified Treemap (Bruls et al.)
//! * Uniform-grid [`SpatialGrid`] for O(1) hit-testing.

use super::{NodeKind, SpaceTree};

/// Synthetic node ID representing grouped tiny remainder items (`"Others"`).
pub const OTHERS_NODE_ID: u32 = u32::MAX - 1;

/// Summary of tiny remainder items grouped into an expandable `"Others"` block/bubble.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OthersSummary {
    pub count: u32,
    pub allocated: u64,
    pub reclaimable: u64,
}

/// Active Space Lens visualization mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum LayoutMode {
    /// Interactive zoomable bubble chart.
    #[default]
    Bubbles,
    /// Squarified treemap.
    Treemap,
}

/// One positioned circle in a [`BubbleLayout`].
#[derive(Debug, Clone, Copy)]
pub struct BubbleItem {
    /// Arena node index.
    pub node_id: u32,
    /// Relative depth from focus (`1` = direct child, `2` = grandchild).
    pub rel_depth: u8,
    /// Center X in viewport pixels.
    pub x: f32,
    /// Center Y in viewport pixels.
    pub y: f32,
    /// Radius in viewport pixels.
    pub r: f32,
    /// Node kind (drives color / hatching / badge).
    pub kind: NodeKind,
}

/// One positioned rectangle in a [`TreemapLayout`].
#[derive(Debug, Clone, Copy)]
pub struct TreemapRect {
    /// Arena node index.
    pub node_id: u32,
    /// Top-left X in viewport pixels.
    pub x: f32,
    /// Top-left Y in viewport pixels.
    pub y: f32,
    /// Width in pixels.
    pub w: f32,
    /// Height in pixels.
    pub h: f32,
    /// Node kind.
    pub kind: NodeKind,
}

/// Uniform-grid spatial index for O(1) hit-testing.
#[derive(Debug, Clone)]
pub struct SpatialGrid {
    cols: usize,
    rows: usize,
    cell_w: f32,
    cell_h: f32,
    cells: Vec<Vec<usize>>,
}

impl SpatialGrid {
    fn new(width: f32, height: f32, cols: usize, rows: usize) -> Self {
        let cols = cols.max(1);
        let rows = rows.max(1);
        Self {
            cols,
            rows,
            cell_w: (width.max(1.0)) / cols as f32,
            cell_h: (height.max(1.0)) / rows as f32,
            cells: vec![Vec::new(); cols * rows],
        }
    }

    fn insert_bbox(&mut self, item_idx: usize, min_x: f32, min_y: f32, max_x: f32, max_y: f32) {
        let c0 = ((min_x / self.cell_w).floor() as isize).clamp(0, self.cols as isize - 1) as usize;
        let c1 = ((max_x / self.cell_w).floor() as isize).clamp(0, self.cols as isize - 1) as usize;
        let r0 = ((min_y / self.cell_h).floor() as isize).clamp(0, self.rows as isize - 1) as usize;
        let r1 = ((max_y / self.cell_h).floor() as isize).clamp(0, self.rows as isize - 1) as usize;
        for r in r0..=r1 {
            for c in c0..=c1 {
                self.cells[r * self.cols + c].push(item_idx);
            }
        }
    }

    fn candidates_at(&self, x: f32, y: f32) -> &[usize] {
        if x < 0.0 || y < 0.0 {
            return &[];
        }
        let c = (x / self.cell_w).floor() as usize;
        let r = (y / self.cell_h).floor() as usize;
        if c >= self.cols || r >= self.rows {
            return &[];
        }
        &self.cells[r * self.cols + c]
    }
}

/// Cached bubble layout for `(focus_node, generation, viewport)`.
#[derive(Debug, Clone)]
pub struct BubbleLayout {
    /// Focused directory node.
    pub focus_node: u32,
    /// Tree generation when computed.
    pub generation: u64,
    /// Positioned bubbles (depth 1 first, then depth 2 inside their parents).
    pub items: Vec<BubbleItem>,
    /// Grouped remainder items, if tiny tail entries were folded into an `"Others"` bubble.
    pub others: Option<OthersSummary>,
    grid: SpatialGrid,
}

impl BubbleLayout {
    /// O(1) hit-test returning the deepest bubble containing `(x, y)`.
    pub fn hit_test(&self, x: f32, y: f32) -> Option<u32> {
        let mut best: Option<(u8, f32, u32)> = None;
        for &idx in self.grid.candidates_at(x, y) {
            let b = self.items[idx];
            let dx = x - b.x;
            let dy = y - b.y;
            if dx * dx + dy * dy <= b.r * b.r {
                let replace = match best {
                    None => true,
                    Some((depth, r, _)) => b.rel_depth > depth || (b.rel_depth == depth && b.r < r),
                };
                if replace {
                    best = Some((b.rel_depth, b.r, b.node_id));
                }
            }
        }
        best.map(|(_, _, id)| id)
    }
}

/// Cached treemap layout for `(focus_node, generation, viewport)`.
#[derive(Debug, Clone)]
pub struct TreemapLayout {
    /// Focused directory node.
    pub focus_node: u32,
    /// Tree generation when computed.
    pub generation: u64,
    /// Positioned rectangles.
    pub items: Vec<TreemapRect>,
    /// Grouped remainder items, if tiny tail entries were folded into an `"Others"` tile.
    pub others: Option<OthersSummary>,
    grid: SpatialGrid,
}

impl TreemapLayout {
    /// O(1) hit-test returning the rectangle containing `(x, y)`.
    pub fn hit_test(&self, x: f32, y: f32) -> Option<u32> {
        for &idx in self.grid.candidates_at(x, y) {
            let r = self.items[idx];
            if x >= r.x && x <= r.x + r.w && y >= r.y && y <= r.y + r.h {
                return Some(r.node_id);
            }
        }
        None
    }
}

/// Partitions `children` (sorted descending by size) into primary visible items plus an
/// optional [`OthersSummary`] folding tiny tail items (`< min_share` of total weight once
/// at least `min_visible` items are shown) so layouts never cram unreadable slivers.
fn group_tail_items(
    tree: &SpaceTree,
    children: &[u32],
    min_visible: usize,
    min_share: f64,
    expand_others: bool,
) -> (Vec<(u32, u64, NodeKind)>, Option<OthersSummary>) {
    let total_w: f64 = children
        .iter()
        .map(|&cid| {
            let n = &tree.nodes[cid as usize];
            n.allocated.max(n.logical).max(4096) as f64
        })
        .sum();
    if total_w <= 0.0 || expand_others || children.len() <= min_visible + 1 {
        let all = children
            .iter()
            .map(|&cid| {
                let n = &tree.nodes[cid as usize];
                (cid, n.allocated.max(n.logical).max(4096), n.kind)
            })
            .collect();
        return (all, None);
    }

    let mut visible = Vec::with_capacity(children.len());
    let mut others = OthersSummary::default();
    let mut others_weight = 0u64;

    for (idx, &cid) in children.iter().enumerate() {
        let n = &tree.nodes[cid as usize];
        let w = n.allocated.max(n.logical).max(4096);
        let share = (w as f64) / total_w;
        if idx >= min_visible && share < min_share {
            others.count = others.count.saturating_add(1);
            others.allocated = others.allocated.saturating_add(n.allocated);
            others.reclaimable = others.reclaimable.saturating_add(n.reclaimable);
            others_weight = others_weight.saturating_add(w);
        } else {
            visible.push((cid, w, n.kind));
        }
    }

    // Only emit a synthetic `Others` item when 2+ tiny items were grouped; a single item
    // is clearer shown directly.
    if others.count >= 2 {
        visible.push((OTHERS_NODE_ID, others_weight.max(4096), NodeKind::Collapsed));
        (visible, Some(others))
    } else {
        let all = children
            .iter()
            .map(|&cid| {
                let n = &tree.nodes[cid as usize];
                (cid, n.allocated.max(n.logical).max(4096), n.kind)
            })
            .collect();
        (all, None)
    }
}

/// Computes a 2-level circle-packing layout (focus children + grandchildren) fitted into
/// `(width, height)` with clean outer padding and optional tiny-item grouping.
pub fn compute_bubble_layout(
    tree: &SpaceTree,
    focus_node: u32,
    width: f32,
    height: f32,
) -> BubbleLayout {
    compute_bubble_layout_opts(tree, focus_node, width, height, false)
}

/// Computes a 2-level circle-packing layout, optionally expanding tiny `"Others"` items.
pub fn compute_bubble_layout_opts(
    tree: &SpaceTree,
    focus_node: u32,
    width: f32,
    height: f32,
    expand_others: bool,
) -> BubbleLayout {
    let mut items = Vec::new();
    let mut grid = SpatialGrid::new(width, height, 32, 32);

    let children = tree.children_of(focus_node);
    if children.is_empty() || width <= 4.0 || height <= 4.0 {
        return BubbleLayout {
            focus_node,
            generation: tree.generation,
            items,
            others: None,
            grid,
        };
    }

    let (grouped, others) = group_tail_items(tree, &children, 12, 0.005, expand_others);

    // Radii proportional to sqrt(weight), with a small floor so locked/cloud items stay visible.
    let weights: Vec<f32> = grouped
        .iter()
        .map(|&(_, w, _)| (w as f64).sqrt() as f32)
        .collect();

    let packed = pack_circles(&weights);
    let (enc_x, enc_y, enc_r) = enclosing_circle(&packed);
    let usable_r = (width.min(height) * 0.44).max(1.0);
    let scale = if enc_r > 0.0 { usable_r / enc_r } else { 1.0 };
    let cx = width * 0.5;
    let cy = height * 0.5;

    for (i, &(cid, _, kind)) in grouped.iter().enumerate() {
        let (px, py, pr) = packed[i];
        let x = cx + (px - enc_x) * scale;
        let y = cy + (py - enc_y) * scale;
        let r = (pr * scale).max(0.5);
        if r < 1.0 {
            continue;
        }
        let item_idx = items.len();
        items.push(BubbleItem {
            node_id: cid,
            rel_depth: 1,
            x,
            y,
            r,
            kind,
        });
        grid.insert_bbox(item_idx, x - r, y - r, x + r, y + r);

        // Depth + 2: pack top grandchildren inside large enough parent directories.
        if cid != OTHERS_NODE_ID && kind == NodeKind::Dir && r >= 24.0 {
            let grand: Vec<u32> = tree.children_of(cid).into_iter().take(24).collect();
            if !grand.is_empty() {
                let gweights: Vec<f32> = grand
                    .iter()
                    .map(|&gid| {
                        let n = &tree.nodes[gid as usize];
                        (n.allocated.max(n.logical).max(4096) as f64).sqrt() as f32
                    })
                    .collect();
                let gpacked = pack_circles(&gweights);
                let (gx0, gy0, gr0) = enclosing_circle(&gpacked);
                let gscale = if gr0 > 0.0 { (r * 0.84) / gr0 } else { 1.0 };
                for (gi, &gid) in grand.iter().enumerate() {
                    let (gpx, gpy, gpr) = gpacked[gi];
                    let gx = x + (gpx - gx0) * gscale;
                    let gy = y + (gpy - gy0) * gscale;
                    let gr = gpr * gscale;
                    if gr < 2.0 {
                        continue;
                    }
                    let gkind = tree.nodes[gid as usize].kind;
                    let gidx = items.len();
                    items.push(BubbleItem {
                        node_id: gid,
                        rel_depth: 2,
                        x: gx,
                        y: gy,
                        r: gr,
                        kind: gkind,
                    });
                    grid.insert_bbox(gidx, gx - gr, gy - gr, gx + gr, gy + gr);
                }
            }
        }
    }

    BubbleLayout {
        focus_node,
        generation: tree.generation,
        items,
        others,
        grid,
    }
}

/// Computes a squarified treemap (Bruls et al.) for `focus_node`'s children.
pub fn compute_treemap_layout(
    tree: &SpaceTree,
    focus_node: u32,
    width: f32,
    height: f32,
) -> TreemapLayout {
    compute_treemap_layout_opts(tree, focus_node, width, height, false)
}

/// Computes a squarified treemap with inner padding and optional `"Others"` expansion.
pub fn compute_treemap_layout_opts(
    tree: &SpaceTree,
    focus_node: u32,
    width: f32,
    height: f32,
    expand_others: bool,
) -> TreemapLayout {
    let mut items = Vec::new();
    let mut grid = SpatialGrid::new(width, height, 32, 32);

    let children = tree.children_of(focus_node);
    if children.is_empty() || width <= 4.0 || height <= 4.0 {
        return TreemapLayout {
            focus_node,
            generation: tree.generation,
            items,
            others: None,
            grid,
        };
    }

    let pad = 12.0f32;
    let mut rx = pad;
    let mut ry = pad;
    let mut rw = (width - pad * 2.0).max(1.0);
    let mut rh = (height - pad * 2.0).max(1.0);

    let (grouped, others) = group_tail_items(tree, &children, 10, 0.006, expand_others);
    let total: f64 = grouped.iter().map(|(_, w, _)| *w as f64).sum();
    if total <= 0.0 {
        return TreemapLayout {
            focus_node,
            generation: tree.generation,
            items,
            others: None,
            grid,
        };
    }

    let scale = (rw as f64 * rh as f64) / total;
    let areas: Vec<(u32, f64, NodeKind)> = grouped
        .into_iter()
        .map(|(id, w, kind)| (id, w as f64 * scale, kind))
        .collect();

    let mut start = 0usize;
    while start < areas.len() {
        let short_side = rw.min(rh) as f64;
        let mut end = start + 1;
        let mut row_sum = areas[start].1;
        let mut best_worst = worst_aspect(&areas[start..end], row_sum, short_side);

        while end < areas.len() {
            let next_sum = row_sum + areas[end].1;
            let next_worst = worst_aspect(&areas[start..=end], next_sum, short_side);
            if next_worst <= best_worst {
                row_sum = next_sum;
                best_worst = next_worst;
                end += 1;
            } else {
                break;
            }
        }

        // Lay out areas[start..end] along the shorter side.
        let vertical_strip = rw >= rh;
        if vertical_strip {
            let strip_w = if rh > 0.0 {
                (row_sum / rh as f64) as f32
            } else {
                0.0
            };
            let mut cy = ry;
            for &(cid, area, kind) in &areas[start..end] {
                let h = if strip_w > 0.0 {
                    (area / strip_w as f64) as f32
                } else {
                    0.0
                };
                let idx = items.len();
                let rect = TreemapRect {
                    node_id: cid,
                    x: rx + 2.0,
                    y: cy + 2.0,
                    w: (strip_w - 4.0).max(1.0),
                    h: (h - 4.0).max(1.0),
                    kind,
                };
                grid.insert_bbox(idx, rect.x, rect.y, rect.x + rect.w, rect.y + rect.h);
                items.push(rect);
                cy += h;
            }
            rx += strip_w;
            rw = (rw - strip_w).max(0.0);
        } else {
            let strip_h = if rw > 0.0 {
                (row_sum / rw as f64) as f32
            } else {
                0.0
            };
            let mut cx = rx;
            for &(cid, area, kind) in &areas[start..end] {
                let w = if strip_h > 0.0 {
                    (area / strip_h as f64) as f32
                } else {
                    0.0
                };
                let idx = items.len();
                let rect = TreemapRect {
                    node_id: cid,
                    x: cx + 2.0,
                    y: ry + 2.0,
                    w: (w - 4.0).max(1.0),
                    h: (strip_h - 4.0).max(1.0),
                    kind,
                };
                grid.insert_bbox(idx, rect.x, rect.y, rect.x + rect.w, rect.y + rect.h);
                items.push(rect);
                cx += w;
            }
            ry += strip_h;
            rh = (rh - strip_h).max(0.0);
        }

        start = end;
    }

    TreemapLayout {
        focus_node,
        generation: tree.generation,
        items,
        others,
        grid,
    }
}

fn worst_aspect(row: &[(u32, f64, NodeKind)], sum: f64, side: f64) -> f64 {
    if row.is_empty() || sum <= 0.0 || side <= 0.0 {
        return f64::INFINITY;
    }
    let s2 = sum * sum;
    let side2 = side * side;
    let mut max_r = 0.0f64;
    for &(_, a, _) in row {
        if a <= 0.0 {
            continue;
        }
        let r = (side2 * a / s2).max(s2 / (side2 * a));
        if r > max_r {
            max_r = r;
        }
    }
    max_r
}

/// Front-chain circle packing (Wang et al. / d3-hierarchy style): packs circles tangent
/// to two existing circles, choosing the placement closest to the origin without overlap.
fn pack_circles(radii: &[f32]) -> Vec<(f32, f32, f32)> {
    let n = radii.len();
    if n == 0 {
        return Vec::new();
    }
    if n == 1 {
        return vec![(0.0, 0.0, radii[0])];
    }

    let mut placed: Vec<(f32, f32, f32)> = Vec::with_capacity(n);
    let r0 = radii[0];
    let r1 = radii[1];
    placed.push((-r1, 0.0, r0));
    placed.push((r0, 0.0, r1));

    let mut chain: Vec<usize> = vec![0, 1];
    for &r in &radii[2..] {
        let mut best: Option<(f32, f32, f32, usize)> = None; // (dist2, x, y, insert_pos)
        let len = chain.len();
        for i in 0..len {
            let a = placed[chain[i]];
            let b = placed[chain[(i + 1) % len]];
            for (cx, cy) in tangent_candidates(a, b, r) {
                if !overlaps_any(&placed, cx, cy, r) {
                    let d2 = cx * cx + cy * cy;
                    if best.is_none_or(|(bd, _, _, _)| d2 < bd) {
                        best = Some((d2, cx, cy, i + 1));
                    }
                }
            }
        }
        let (x, y, pos) = match best {
            Some((_, x, y, pos)) => (x, y, pos),
            None => {
                // Fallback: place radially outside the current bounding radius.
                let (_, _, enc_r) = enclosing_circle(&placed);
                (enc_r + r, 0.0, chain.len())
            }
        };
        let new_idx = placed.len();
        placed.push((x, y, r));
        if chain.len() < 48 {
            chain.insert(pos.min(chain.len()), new_idx);
        } else {
            // Keep front-chain bounded for fast packing on huge directories.
            let slot = pos % chain.len();
            chain[slot] = new_idx;
        }
    }

    placed
}

fn tangent_candidates(a: (f32, f32, f32), b: (f32, f32, f32), r: f32) -> [(f32, f32); 2] {
    let dx = b.0 - a.0;
    let dy = b.1 - a.1;
    let d2 = dx * dx + dy * dy;
    let d = d2.sqrt().max(1e-5);
    let ra = a.2 + r;
    let rb = b.2 + r;
    let l = (d2 + ra * ra - rb * rb) / (2.0 * d);
    let h = (ra * ra - l * l).max(0.0).sqrt();
    let ux = dx / d;
    let uy = dy / d;
    let px = a.0 + l * ux;
    let py = a.1 + l * uy;
    [(px - h * uy, py + h * ux), (px + h * uy, py - h * ux)]
}

fn overlaps_any(placed: &[(f32, f32, f32)], x: f32, y: f32, r: f32) -> bool {
    for &(px, py, pr) in placed {
        let dx = x - px;
        let dy = y - py;
        let min_d = (r + pr) * 0.995;
        if dx * dx + dy * dy < min_d * min_d {
            return true;
        }
    }
    false
}

fn enclosing_circle(circles: &[(f32, f32, f32)]) -> (f32, f32, f32) {
    if circles.is_empty() {
        return (0.0, 0.0, 0.0);
    }
    let mut min_x = f32::INFINITY;
    let mut max_x = f32::NEG_INFINITY;
    let mut min_y = f32::INFINITY;
    let mut max_y = f32::NEG_INFINITY;
    for &(x, y, r) in circles {
        min_x = min_x.min(x - r);
        max_x = max_x.max(x + r);
        min_y = min_y.min(y - r);
        max_y = max_y.max(y + r);
    }
    let cx = (min_x + max_x) * 0.5;
    let cy = (min_y + max_y) * 0.5;
    let mut max_r = 0.0f32;
    for &(x, y, r) in circles {
        let d = ((x - cx).powi(2) + (y - cy).powi(2)).sqrt() + r;
        if d > max_r {
            max_r = d;
        }
    }
    (cx, cy, max_r)
}
