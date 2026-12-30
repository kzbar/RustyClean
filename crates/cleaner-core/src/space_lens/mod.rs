//! Space Lens: compact arena directory tree, APFS-aware accounting, Top-K collapse,
//! and renderer-agnostic Circle Packing + Squarified Treemap layouts.

pub mod layout;

#[cfg(test)]
mod tests;

use std::collections::{HashMap, HashSet};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::model::{ModuleId, Sizes};
use crate::path::lexical_normalize;
use crate::scanner::{EventSink, SkipReason};
use crate::walker::{WalkConfig, build_walker_pool, walk_dir};

/// Default maximum children kept per directory before collapsing the tail into a
/// synthetic `"… N smaller items"` node.
pub const DEFAULT_TOP_K: usize = 256;

/// Sentinel index for "no parent / no child / no sibling".
pub const NONE_IDX: u32 = u32::MAX;

/// APFS-specific metadata probed by the platform layer (`cleaner-macos`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ApfsMeta {
    /// Bytes private to this file (reclaimable on delete); `None` if unsupported.
    pub private_size: Option<u64>,
    /// `true` when `EF_MAY_SHARE_BLOCKS` is set (APFS clone).
    pub may_share_blocks: bool,
    /// `true` when `SF_DATALESS` is set (cloud-only placeholder).
    pub dataless: bool,
}

/// Platform hook for querying APFS private size / clone / dataless attributes.
pub trait ApfsProbe: Send + Sync {
    /// Probes APFS metadata for a single regular file (`lstat` semantics).
    fn probe(&self, path: &Path) -> ApfsMeta;
}

/// No-op APFS probe (used in unit tests where `reclaimable == allocated`).
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopApfsProbe;

impl ApfsProbe for NoopApfsProbe {
    fn probe(&self, _path: &Path) -> ApfsMeta {
        ApfsMeta::default()
    }
}

/// Compact handle into [`StringArena`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct StrId {
    offset: u32,
    len: u32,
}

/// Contiguous UTF-8 string arena so every [`Node`] stores 8 bytes instead of a 24-byte `String`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StringArena {
    buf: String,
}

impl StringArena {
    /// Interns `s` and returns its handle.
    pub fn push(&mut self, s: &str) -> StrId {
        let offset = u32::try_from(self.buf.len()).unwrap_or(u32::MAX);
        let len = u32::try_from(s.len()).unwrap_or(0);
        self.buf.push_str(s);
        StrId { offset, len }
    }

    /// Resolves a handle back to `&str`.
    pub fn get(&self, id: StrId) -> &str {
        let start = id.offset as usize;
        let end = start.saturating_add(id.len as usize);
        self.buf.get(start..end).unwrap_or("")
    }
}

/// Classification of a [`Node`] in the [`SpaceTree`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum NodeKind {
    /// Regular directory.
    Dir = 0,
    /// Regular file.
    File = 1,
    /// Symbolic link (never followed).
    Symlink = 2,
    /// macOS package bundle (`.app`, `.photoslibrary`, `.photolibrary`) shown as a leaf.
    PackageBundle = 3,
    /// Synthetic bucket collapsing tail entries beyond `top_k` (`"… N smaller items"`).
    Collapsed = 4,
    /// TCC-denied or unreadable directory (rendered hatched in Space Lens).
    Locked = 5,
    /// Cloud-only placeholder (`SF_DATALESS`, 0 allocated bytes).
    CloudPlaceholder = 6,
}

/// One node in the compact arena tree (~56 bytes).
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct Node {
    /// Interned basename.
    pub name: StrId,
    /// Parent node index, or [`NONE_IDX`] for root.
    pub parent: u32,
    /// First child index, or [`NONE_IDX`].
    pub first_child: u32,
    /// Next sibling index, or [`NONE_IDX`].
    pub next_sibling: u32,
    /// Apparent logical size (`st_size` sum).
    pub logical: u64,
    /// Allocated disk size (`st_blocks * 512` sum, hardlinks deduplicated).
    pub allocated: u64,
    /// APFS reclaimable size (`ATTR_CMNEXT_PRIVATESIZE` sum; `0` for pure clones / dataless).
    pub reclaimable: u64,
    /// File count inside this node.
    pub files: u32,
    /// Number of collapsed items (non-zero only for [`NodeKind::Collapsed`]).
    pub collapsed_count: u32,
    /// Node kind.
    pub kind: NodeKind,
}

/// Compact arena-allocated directory tree produced by Space Lens.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpaceTree {
    /// Root path that was scanned.
    pub root: PathBuf,
    /// Arena of nodes (`nodes[0]` is always the root).
    pub nodes: Vec<Node>,
    /// Interned node names.
    pub strings: StringArena,
    /// Monotonically incremented whenever the tree changes (for layout cache invalidation).
    pub generation: u64,
    /// Top-K child retention limit per directory.
    pub top_k: usize,
    /// Count of TCC-denied directories encountered.
    pub skipped_tcc: u64,
    /// Count of other skipped paths.
    pub skipped_other: u64,
    /// `true` if the scan was cancelled before completion.
    pub cancelled: bool,
}

impl SpaceTree {
    /// Scans `root` into a compact [`SpaceTree`] with Top-K collapse and APFS-aware accounting.
    pub fn scan(
        root: &Path,
        top_k: usize,
        apfs: &dyn ApfsProbe,
        walk_config: &WalkConfig,
        sink: &EventSink,
        cancel: &CancellationToken,
    ) -> Self {
        let top_k = top_k.max(1);
        let module = ModuleId("space_lens".into());
        let pool = build_walker_pool(walk_config.threads).ok();
        let walk = walk_dir(root, &module, walk_config, pool, sink, cancel);

        let mut strings = StringArena::default();
        let root_name = root
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("/");
        let root_str = strings.push(root_name);

        let mut nodes = vec![Node {
            name: root_str,
            parent: NONE_IDX,
            first_child: NONE_IDX,
            next_sibling: NONE_IDX,
            logical: 0,
            allocated: 0,
            reclaimable: 0,
            files: 0,
            collapsed_count: 0,
            kind: NodeKind::Dir,
        }];

        let mut path_to_idx: HashMap<PathBuf, u32> = HashMap::new();
        path_to_idx.insert(root.to_path_buf(), 0);

        let mut tcc_locked_paths: HashSet<PathBuf> = HashSet::new();
        let mut skipped_tcc = 0u64;
        let mut skipped_other = 0u64;
        for skip in &walk.skipped {
            match skip.reason {
                SkipReason::TccDenied | SkipReason::PermissionDenied => {
                    if skip.reason == SkipReason::TccDenied {
                        skipped_tcc += 1;
                    } else {
                        skipped_other += 1;
                    }
                    tcc_locked_paths.insert(skip.path.clone());
                }
                _ => skipped_other += 1,
            }
        }

        // If cancelled during traversal, return immediately instead of sorting and
        // probing APFS metadata across hundreds of thousands of entries.
        if walk.cancelled || cancel.is_cancelled() {
            return Self {
                root: root.to_path_buf(),
                nodes,
                strings,
                generation: 1,
                top_k,
                skipped_tcc,
                skipped_other,
                cancelled: true,
            };
        }

        // Sort entries by depth ascending so parents are always created before children.
        let mut entries = walk.entries;
        entries.sort_by_key(|e| e.depth);

        // Track package bundle ancestors so we fold their contents into the bundle leaf.
        let mut package_bundles: HashMap<PathBuf, u32> = HashMap::new();
        let mut seen_hardlinks: HashSet<(u64, u64)> = HashSet::new();
        let mut cancelled = false;

        for (entry_idx, entry) in entries.iter().enumerate() {
            if (entry_idx & 0x3FF) == 0 && cancel.is_cancelled() {
                cancelled = true;
                break;
            }
            if entry.depth == 0 {
                continue;
            }

            // If this entry lives inside a package bundle (.app / .photoslibrary), fold its
            // size into the bundle leaf without adding child nodes.
            if let Some(&bundle_idx) = find_ancestor_bundle(&entry.path, &package_bundles) {
                if !entry.is_dir {
                    let (logical, allocated, reclaimable) =
                        file_sizes(entry, apfs, &mut seen_hardlinks);
                    let b = &mut nodes[bundle_idx as usize];
                    b.logical = b.logical.saturating_add(logical);
                    b.allocated = b.allocated.saturating_add(allocated);
                    b.reclaimable = b.reclaimable.saturating_add(reclaimable);
                    b.files = b.files.saturating_add(1);
                }
                continue;
            }

            let Some(parent_path) = entry.path.parent() else {
                continue;
            };
            let Some(&parent_idx) = path_to_idx.get(parent_path) else {
                continue;
            };

            let name = entry
                .path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("?");
            let name_id = strings.push(name);

            let (kind, logical, allocated, reclaimable, files) = if entry.is_symlink {
                (
                    NodeKind::Symlink,
                    entry.sizes.logical,
                    entry.sizes.allocated,
                    entry.sizes.allocated,
                    1,
                )
            } else if entry.is_dir {
                if tcc_locked_paths.contains(&entry.path) {
                    (NodeKind::Locked, 0, 0, 0, 0)
                } else if is_package_bundle_name(name) {
                    (NodeKind::PackageBundle, 0, 0, 0, 0)
                } else {
                    (NodeKind::Dir, 0, 0, 0, 0)
                }
            } else {
                let meta = apfs.probe(&entry.path);
                if meta.dataless {
                    (NodeKind::CloudPlaceholder, entry.sizes.logical, 0, 0, 1)
                } else {
                    let (l, a, r) = file_sizes_with_meta(entry, meta, &mut seen_hardlinks);
                    (NodeKind::File, l, a, r, 1)
                }
            };

            let idx = u32::try_from(nodes.len()).unwrap_or(u32::MAX - 1);
            let old_first = nodes[parent_idx as usize].first_child;
            nodes[parent_idx as usize].first_child = idx;
            nodes.push(Node {
                name: name_id,
                parent: parent_idx,
                first_child: NONE_IDX,
                next_sibling: old_first,
                logical,
                allocated,
                reclaimable,
                files,
                collapsed_count: 0,
                kind,
            });

            if kind == NodeKind::Dir {
                path_to_idx.insert(entry.path.clone(), idx);
            } else if kind == NodeKind::PackageBundle {
                package_bundles.insert(entry.path.clone(), idx);
            }
        }

        // Bottom-up size aggregation (nodes are ordered by non-decreasing depth, so reverse
        // index order guarantees every child is processed before its parent).
        for idx in (1..nodes.len()).rev() {
            let parent = nodes[idx].parent;
            if parent != NONE_IDX {
                let (l, a, r, f) = (
                    nodes[idx].logical,
                    nodes[idx].allocated,
                    nodes[idx].reclaimable,
                    nodes[idx].files,
                );
                let p = &mut nodes[parent as usize];
                p.logical = p.logical.saturating_add(l);
                p.allocated = p.allocated.saturating_add(a);
                p.reclaimable = p.reclaimable.saturating_add(r);
                p.files = p.files.saturating_add(f);
            }
        }

        let mut tree = Self {
            root: root.to_path_buf(),
            nodes,
            strings,
            generation: 1,
            top_k,
            skipped_tcc,
            skipped_other,
            cancelled: walk.cancelled || cancelled || cancel.is_cancelled(),
        };
        tree.apply_top_k_collapse();
        tree
    }

    /// Re-sorts every directory's children by `allocated` descending and collapses any
    /// children beyond `self.top_k` into a synthetic [`NodeKind::Collapsed`] node.
    fn apply_top_k_collapse(&mut self) {
        let dir_count = self.nodes.len();
        for dir_idx in 0..dir_count {
            if self.nodes[dir_idx].kind != NodeKind::Dir {
                continue;
            }
            let mut children = self.children_of(dir_idx as u32);
            if children.is_empty() {
                continue;
            }
            children.sort_by(|&a, &b| {
                let na = &self.nodes[a as usize];
                let nb = &self.nodes[b as usize];
                nb.allocated
                    .cmp(&na.allocated)
                    .then_with(|| nb.logical.cmp(&na.logical))
            });

            if children.len() > self.top_k {
                let tail = children.split_off(self.top_k);
                let count = u32::try_from(tail.len()).unwrap_or(u32::MAX);
                let mut logical = 0u64;
                let mut allocated = 0u64;
                let mut reclaimable = 0u64;
                let mut files = 0u32;
                for &cid in &tail {
                    let n = &self.nodes[cid as usize];
                    logical = logical.saturating_add(n.logical);
                    allocated = allocated.saturating_add(n.allocated);
                    reclaimable = reclaimable.saturating_add(n.reclaimable);
                    files = files.saturating_add(n.files);
                }
                let label = self.strings.push(&format!("… {count} smaller items"));
                let synth_idx = u32::try_from(self.nodes.len()).unwrap_or(u32::MAX - 1);
                self.nodes.push(Node {
                    name: label,
                    parent: dir_idx as u32,
                    first_child: NONE_IDX,
                    next_sibling: NONE_IDX,
                    logical,
                    allocated,
                    reclaimable,
                    files,
                    collapsed_count: count,
                    kind: NodeKind::Collapsed,
                });
                children.push(synth_idx);
            }

            // Re-link `first_child` / `next_sibling` in sorted descending order.
            self.nodes[dir_idx].first_child = children[0];
            for pair in children.windows(2) {
                self.nodes[pair[0] as usize].next_sibling = pair[1];
            }
            if let Some(&last) = children.last() {
                self.nodes[last as usize].next_sibling = NONE_IDX;
            }
        }
    }

    /// Direct children indices of `node_idx` in display order.
    pub fn children_of(&self, node_idx: u32) -> Vec<u32> {
        let mut out = Vec::new();
        let Some(node) = self.nodes.get(node_idx as usize) else {
            return out;
        };
        let mut cur = node.first_child;
        while cur != NONE_IDX {
            out.push(cur);
            cur = self
                .nodes
                .get(cur as usize)
                .map_or(NONE_IDX, |n| n.next_sibling);
        }
        out
    }

    /// Basename of `node_idx`.
    pub fn name_of(&self, node_idx: u32) -> &str {
        self.nodes
            .get(node_idx as usize)
            .map_or("", |n| self.strings.get(n.name))
    }

    /// Full filesystem path reconstructed by walking `parent` pointers back to root.
    pub fn path_of(&self, node_idx: u32) -> PathBuf {
        let mut parts = Vec::new();
        let mut cur = node_idx;
        while cur != NONE_IDX && cur != 0 {
            if let Some(n) = self.nodes.get(cur as usize) {
                parts.push(self.strings.get(n.name));
                cur = n.parent;
            } else {
                break;
            }
        }
        let mut path = self.root.clone();
        for part in parts.into_iter().rev() {
            path.push(part);
        }
        path
    }

    /// Breadcrumb chain from root (`0`) down to `node_idx`.
    pub fn breadcrumbs(&self, node_idx: u32) -> Vec<(u32, String)> {
        let mut chain = Vec::new();
        let mut cur = node_idx;
        while cur != NONE_IDX {
            if let Some(n) = self.nodes.get(cur as usize) {
                chain.push((cur, self.strings.get(n.name).to_string()));
                cur = n.parent;
            } else {
                break;
            }
        }
        chain.reverse();
        chain
    }

    /// Root node summary.
    pub fn root_node(&self) -> &Node {
        &self.nodes[0]
    }

    /// Serializable JSON summary for CLI / inspection.
    pub fn summary(&self, focus: u32) -> SpaceTreeSummary {
        let node = self.nodes.get(focus as usize).unwrap_or(&self.nodes[0]);
        let children = self
            .children_of(focus)
            .into_iter()
            .filter_map(|cid| {
                let c = self.nodes.get(cid as usize)?;
                Some(SpaceChildSummary {
                    id: cid,
                    name: self.strings.get(c.name).to_string(),
                    path: self.path_of(cid),
                    kind: c.kind,
                    sizes: Sizes {
                        logical: c.logical,
                        allocated: c.allocated,
                    },
                    reclaimable: c.reclaimable,
                    files: c.files,
                    collapsed_count: c.collapsed_count,
                })
            })
            .collect();
        SpaceTreeSummary {
            root: self.root.clone(),
            focus_path: self.path_of(focus),
            total_nodes: self.nodes.len(),
            top_k: self.top_k,
            logical_bytes: node.logical,
            allocated_bytes: node.allocated,
            reclaimable_bytes: node.reclaimable,
            files: node.files,
            skipped_tcc: self.skipped_tcc,
            skipped_other: self.skipped_other,
            cancelled: self.cancelled,
            children,
        }
    }

    /// Finds a still-attached, non-root, non-collapsed node by its filesystem path in
    /// `O(depth * branching_factor)` time by walking down from root `0`, avoiding any
    /// full-arena scan.
    pub fn find_node_by_path(&self, target: &Path) -> Option<u32> {
        if self.nodes.len() <= 1 {
            return None;
        }
        let norm_root = lexical_normalize(&self.root).ok()?;
        let norm_target = lexical_normalize(target).ok()?;

        let root_comps: Vec<Component<'_>> = norm_root.components().collect();
        let target_comps: Vec<Component<'_>> = norm_target.components().collect();
        if target_comps.len() <= root_comps.len() {
            return None;
        }

        let comp_eq = |a: Component<'_>, b: Component<'_>| -> bool {
            let a_s = a.as_os_str().to_string_lossy();
            let b_s = b.as_os_str().to_string_lossy();
            if cfg!(any(target_os = "windows", target_os = "macos")) {
                a_s.eq_ignore_ascii_case(&b_s)
            } else {
                a_s == b_s
            }
        };

        for (rc, tc) in root_comps.iter().zip(target_comps.iter()) {
            if !comp_eq(*rc, *tc) {
                return None;
            }
        }

        let mut cur = 0u32;
        for comp in &target_comps[root_comps.len()..] {
            let Component::Normal(seg) = comp else {
                return None;
            };
            let seg_str = seg.to_string_lossy();

            let mut found = None;
            let mut child = self.nodes[cur as usize].first_child;
            while child != NONE_IDX {
                let node = self.nodes[child as usize];
                if node.kind != NodeKind::Collapsed {
                    let name = self.name_of(child);
                    let matches = if cfg!(any(target_os = "windows", target_os = "macos")) {
                        name == seg_str.as_ref() || name.eq_ignore_ascii_case(seg_str.as_ref())
                    } else {
                        name == seg_str.as_ref()
                    };
                    if matches {
                        found = Some(child);
                        break;
                    }
                }
                child = node.next_sibling;
            }
            cur = found?;
        }

        if cur == 0 {
            return None;
        }
        let node = self.nodes[cur as usize];
        if node.parent == NONE_IDX || node.kind == NodeKind::Collapsed {
            return None;
        }
        Some(cur)
    }

    /// Prunes every node matching `removed_paths` from the in-memory arena tree and
    /// subtracts its `logical`, `allocated`, `reclaimable`, and `files` totals from all
    /// ancestor directories up to the root. Increments `generation` if any node was pruned.
    ///
    /// Returns the number of top-level nodes pruned.
    pub fn prune_paths(&mut self, removed_paths: &[PathBuf]) -> usize {
        if removed_paths.is_empty() || self.nodes.len() <= 1 {
            return 0;
        }

        // Resolve each removed path top-down from root in O(depth * branching_factor)
        // rather than scanning the entire arena (which may hold hundreds of thousands of nodes).
        let mut matched: HashSet<u32> = HashSet::new();
        for path in removed_paths {
            if let Some(id) = self.find_node_by_path(path) {
                matched.insert(id);
            }
        }
        if matched.is_empty() {
            return 0;
        }

        // Keep only topmost matches so pruning both a folder and its child never double-subtracts.
        let topmost: Vec<u32> = matched
            .iter()
            .copied()
            .filter(|&id| {
                let mut cur = self.nodes[id as usize].parent;
                while cur != NONE_IDX {
                    if matched.contains(&cur) {
                        return false;
                    }
                    cur = self.nodes[cur as usize].parent;
                }
                true
            })
            .collect();

        let mut pruned = 0usize;
        for id in topmost {
            let node = self.nodes[id as usize];
            let parent = node.parent;
            if parent == NONE_IDX {
                continue;
            }

            // Unlink `id` from `parent`'s child linked list.
            let mut prev = NONE_IDX;
            let mut cur = self.nodes[parent as usize].first_child;
            while cur != NONE_IDX {
                let next = self.nodes[cur as usize].next_sibling;
                if cur == id {
                    if prev == NONE_IDX {
                        self.nodes[parent as usize].first_child = next;
                    } else {
                        self.nodes[prev as usize].next_sibling = next;
                    }
                    break;
                }
                prev = cur;
                cur = next;
            }

            // Detach pruned node and clear its totals.
            let n = &mut self.nodes[id as usize];
            n.parent = NONE_IDX;
            n.next_sibling = NONE_IDX;
            n.first_child = NONE_IDX;
            n.logical = 0;
            n.allocated = 0;
            n.reclaimable = 0;
            n.files = 0;

            // Propagate size & file-count reductions up to the root.
            let mut anc = parent;
            while anc != NONE_IDX {
                let a = &mut self.nodes[anc as usize];
                a.logical = a.logical.saturating_sub(node.logical);
                a.allocated = a.allocated.saturating_sub(node.allocated);
                a.reclaimable = a.reclaimable.saturating_sub(node.reclaimable);
                a.files = a.files.saturating_sub(node.files);
                anc = a.parent;
            }
            pruned += 1;
        }

        if pruned > 0 {
            self.generation = self.generation.saturating_add(1);
        }
        pruned
    }
}

/// JSON-serializable summary of a [`SpaceTree`] focus node.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpaceTreeSummary {
    /// Root path of the scan.
    pub root: PathBuf,
    /// Path of the focused node.
    pub focus_path: PathBuf,
    /// Total nodes in the arena.
    pub total_nodes: usize,
    /// Top-K limit used.
    pub top_k: usize,
    /// Logical bytes under focus.
    pub logical_bytes: u64,
    /// Allocated bytes under focus.
    pub allocated_bytes: u64,
    /// APFS reclaimable bytes under focus.
    pub reclaimable_bytes: u64,
    /// Total files under focus.
    pub files: u32,
    /// TCC-denied skips.
    pub skipped_tcc: u64,
    /// Other non-fatal skips.
    pub skipped_other: u64,
    /// `true` if cancelled.
    pub cancelled: bool,
    /// Top children of the focus node.
    pub children: Vec<SpaceChildSummary>,
}

/// Summary of one direct child in [`SpaceTreeSummary`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpaceChildSummary {
    /// Arena node id.
    pub id: u32,
    /// Basename.
    pub name: String,
    /// Full path.
    pub path: PathBuf,
    /// Node kind.
    pub kind: NodeKind,
    /// Logical + allocated bytes.
    pub sizes: Sizes,
    /// APFS reclaimable bytes.
    pub reclaimable: u64,
    /// File count.
    pub files: u32,
    /// Non-zero for synthetic collapsed nodes.
    pub collapsed_count: u32,
}

fn is_package_bundle_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".app") || lower.ends_with(".photoslibrary") || lower.ends_with(".photolibrary")
}

fn find_ancestor_bundle<'a>(path: &Path, bundles: &'a HashMap<PathBuf, u32>) -> Option<&'a u32> {
    if bundles.is_empty() {
        return None;
    }
    let mut cur = path.parent();
    while let Some(p) = cur {
        if let Some(idx) = bundles.get(p) {
            return Some(idx);
        }
        cur = p.parent();
    }
    None
}

fn file_sizes(
    entry: &crate::walker::WalkEntry,
    apfs: &dyn ApfsProbe,
    seen_hardlinks: &mut HashSet<(u64, u64)>,
) -> (u64, u64, u64) {
    let meta = apfs.probe(&entry.path);
    file_sizes_with_meta(entry, meta, seen_hardlinks)
}

fn file_sizes_with_meta(
    entry: &crate::walker::WalkEntry,
    meta: ApfsMeta,
    seen_hardlinks: &mut HashSet<(u64, u64)>,
) -> (u64, u64, u64) {
    if meta.dataless {
        return (entry.sizes.logical, 0, 0);
    }
    if entry.nlink > 1 && !seen_hardlinks.insert((entry.dev, entry.ino)) {
        return (0, 0, 0);
    }
    let allocated = entry.sizes.allocated;
    let reclaimable = match meta.private_size {
        Some(priv_sz) => priv_sz.min(allocated),
        None => allocated,
    };
    (entry.sizes.logical, allocated, reclaimable)
}
