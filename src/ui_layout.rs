//! Generic layout model shared by WASM guests and the native host.
//!
//! The guest supplies an element tree using shared layout primitives and standard
//! widgets. The host resolves preferred sizes and stretch factors against the
//! current output, then uses the resulting boxes for composition and hit testing.
//! No physical anchor or device-specific size is part of this model.

use std::collections::{HashMap, HashSet};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PointerPolicy {
    #[default]
    Consume,
    PassThrough,
    Observe,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LayoutElement {
    Window,
    HorizontalBox,
    VerticalBox,
    Rectangle,
    Text,
    Stretch,
    Button,
    CheckBox,
    Switch,
    ComboBox,
    Slider,
    SpinBox,
    LineEdit,
    TextEdit,
    Image,
    TouchArea,
    ScrollView,
    ListView,
    Path,
}

impl LayoutElement {
    pub fn is_container(self) -> bool {
        matches!(
            self,
            Self::Window
                | Self::HorizontalBox
                | Self::VerticalBox
                | Self::ScrollView
                | Self::ListView
        )
    }
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct LayoutProperties {
    pub text: Option<String>,
    pub enabled: Option<bool>,
    pub visible: Option<bool>,
    pub checked: Option<bool>,
    pub value: Option<f32>,
    pub minimum: Option<f32>,
    pub maximum: Option<f32>,
    pub step: Option<f32>,
    pub current_index: Option<i32>,
    pub focused: Option<bool>,
    pub multiline: Option<bool>,
    pub caret: Option<u32>,
    pub scroll_offset: Option<f32>,
    pub content_height: Option<f32>,
    pub items: Vec<String>,
    pub path_commands: Option<String>,
    /// Host-validated guest asset id used by an Image node.
    pub image_asset: Option<String>,
    pub fill: Option<[u8; 4]>,
    pub stroke: Option<[u8; 4]>,
    pub stroke_width: Option<f32>,
    /// Native pointer routing. Noninteractive elements always pass through.
    pub pointer_policy: PointerPolicy,
}

#[derive(Clone, Debug, PartialEq)]
pub struct LayoutNode {
    pub id: String,
    pub parent: Option<String>,
    pub order: u32,
    pub element: LayoutElement,
    pub preferred_width: Option<f32>,
    pub preferred_height: Option<f32>,
    pub horizontal_stretch: f32,
    pub vertical_stretch: f32,
    pub interactive: bool,
    pub z_index: i32,
    pub text: Option<String>,
    pub properties: LayoutProperties,
}

impl LayoutNode {
    pub fn pointer_policy(&self) -> PointerPolicy {
        if self.interactive {
            self.properties.pointer_policy
        } else {
            PointerPolicy::PassThrough
        }
    }

    pub fn window(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            parent: None,
            order: 0,
            element: LayoutElement::Window,
            preferred_width: None,
            preferred_height: None,
            horizontal_stretch: 0.0,
            vertical_stretch: 0.0,
            interactive: false,
            z_index: 0,
            text: None,
            properties: LayoutProperties::default(),
        }
    }

    pub fn stretch(id: impl Into<String>, parent: impl Into<String>, order: u32) -> Self {
        Self {
            id: id.into(),
            parent: Some(parent.into()),
            order,
            element: LayoutElement::Stretch,
            preferred_width: Some(0.0),
            preferred_height: Some(0.0),
            horizontal_stretch: 1.0,
            vertical_stretch: 1.0,
            interactive: false,
            z_index: 0,
            text: None,
            properties: LayoutProperties::default(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct LayoutRect {
    pub left: f32,
    pub top: f32,
    pub width: f32,
    pub height: f32,
}

impl LayoutRect {
    pub fn contains(self, x: f32, y: f32) -> bool {
        x >= self.left && y >= self.top && x < self.left + self.width && y < self.top + self.height
    }

    pub fn intersection(self, other: Self) -> Option<Self> {
        let left = self.left.max(other.left);
        let top = self.top.max(other.top);
        let right = (self.left + self.width).min(other.left + other.width);
        let bottom = (self.top + self.height).min(other.top + other.height);
        (right > left && bottom > top).then_some(Self {
            left,
            top,
            width: right - left,
            height: bottom - top,
        })
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct LayoutPlacement {
    pub id: String,
    pub element: LayoutElement,
    pub rect: LayoutRect,
    pub clip: Option<LayoutRect>,
    pub interactive: bool,
    pub pointer_policy: PointerPolicy,
    pub z_index: i32,
    pub text: Option<String>,
    pub properties: LayoutProperties,
}

#[derive(Clone, Debug, PartialEq)]
pub struct LayoutSnapshot {
    pub root: LayoutRect,
    pub placements: Vec<LayoutPlacement>,
}

impl LayoutSnapshot {
    /// Returns the topmost pointer-visible element. `None` means transparent
    /// pass-through to the underlying Android Auto surface.
    pub fn hit_test_placement(&self, x: f32, y: f32) -> Option<&LayoutPlacement> {
        self.placements
            .iter()
            .filter(|placement| {
                placement.pointer_policy != PointerPolicy::PassThrough
                    && placement.rect.contains(x, y)
                    && placement.clip.is_none_or(|clip| clip.contains(x, y))
            })
            .max_by_key(|placement| placement.z_index)
    }

    /// Returns the topmost element id eligible for native pointer delivery.
    pub fn hit_test(&self, x: f32, y: f32) -> Option<&str> {
        self.hit_test_placement(x, y)
            .map(|placement| placement.id.as_str())
    }

    pub fn pointer_policy_at(&self, x: f32, y: f32) -> Option<PointerPolicy> {
        self.hit_test_placement(x, y)
            .map(|placement| placement.pointer_policy)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct LayoutTree {
    nodes: Vec<LayoutNode>,
}

impl LayoutTree {
    pub fn new(nodes: Vec<LayoutNode>) -> Result<Self, String> {
        let mut ids = HashSet::with_capacity(nodes.len());
        let mut roots = 0;
        for node in &nodes {
            if node.id.trim().is_empty() || !ids.insert(node.id.clone()) {
                return Err(format!("layout node id must be unique: {:?}", node.id));
            }
            if node.element == LayoutElement::Window && node.parent.is_none() {
                roots += 1;
            }
            if !node.horizontal_stretch.is_finite()
                || !node.vertical_stretch.is_finite()
                || node.horizontal_stretch < 0.0
                || node.vertical_stretch < 0.0
            {
                return Err(format!("invalid stretch factor for {}", node.id));
            }
            if node
                .preferred_width
                .is_some_and(|value| !value.is_finite() || value < 0.0)
                || node
                    .preferred_height
                    .is_some_and(|value| !value.is_finite() || value < 0.0)
            {
                return Err(format!("invalid preferred size for {}", node.id));
            }
        }
        if roots != 1 {
            return Err("layout tree must have exactly one root Window".into());
        }
        for node in &nodes {
            if let Some(parent) = &node.parent {
                let Some(parent_node) = nodes.iter().find(|candidate| &candidate.id == parent)
                else {
                    return Err(format!(
                        "layout node {} references missing parent {parent}",
                        node.id
                    ));
                };
                if !parent_node.element.is_container() {
                    return Err(format!(
                        "layout node {} has non-container parent {parent}",
                        node.id
                    ));
                }
            }
        }
        let tree = Self { nodes };
        tree.validate_acyclic()?;
        Ok(tree)
    }

    pub fn nodes(&self) -> &[LayoutNode] {
        &self.nodes
    }

    pub fn root(&self) -> &LayoutNode {
        self.nodes
            .iter()
            .find(|node| node.element == LayoutElement::Window && node.parent.is_none())
            .expect("LayoutTree validates one root")
    }

    fn validate_acyclic(&self) -> Result<(), String> {
        let by_id: HashMap<&str, &LayoutNode> = self
            .nodes
            .iter()
            .map(|node| (node.id.as_str(), node))
            .collect();
        for node in &self.nodes {
            let mut seen = HashSet::new();
            let mut current = node;
            while let Some(parent) = &current.parent {
                if !seen.insert(parent.as_str()) {
                    return Err(format!("layout tree contains a cycle at {}", node.id));
                }
                current = by_id[parent.as_str()];
            }
        }
        Ok(())
    }

    pub fn layout(&self, output_size: (usize, usize)) -> LayoutSnapshot {
        let mut children: HashMap<&str, Vec<&LayoutNode>> = HashMap::new();
        for node in &self.nodes {
            if let Some(parent) = &node.parent {
                children.entry(parent.as_str()).or_default().push(node);
            }
        }
        for entries in children.values_mut() {
            entries.sort_by_key(|node| (node.order, node.id.as_str()));
        }
        let root = LayoutRect {
            left: 0.0,
            top: 0.0,
            width: output_size.0 as f32,
            height: output_size.1 as f32,
        };
        let mut placements = Vec::with_capacity(self.nodes.len());
        self.layout_node(self.root(), root, &children, &mut placements);
        self.apply_scroll_layout(&mut placements);
        LayoutSnapshot { root, placements }
    }

    fn layout_node<'a>(
        &'a self,
        node: &'a LayoutNode,
        rect: LayoutRect,
        children: &HashMap<&str, Vec<&'a LayoutNode>>,
        placements: &mut Vec<LayoutPlacement>,
    ) {
        placements.push(LayoutPlacement {
            id: node.id.clone(),
            element: node.element,
            rect,
            clip: None,
            interactive: node.interactive,
            pointer_policy: node.pointer_policy(),
            z_index: node.z_index,
            text: node.text.clone(),
            properties: node.properties.clone(),
        });
        let Some(child_nodes) = children.get(node.id.as_str()) else {
            return;
        };
        match node.element {
            LayoutElement::HorizontalBox => {
                self.layout_horizontal(child_nodes, rect, children, placements)
            }
            LayoutElement::VerticalBox => {
                self.layout_vertical(child_nodes, rect, children, placements, false)
            }
            LayoutElement::ScrollView | LayoutElement::ListView => {
                self.layout_vertical(child_nodes, rect, children, placements, true)
            }
            LayoutElement::Window => {
                self.layout_vertical(child_nodes, rect, children, placements, false)
            }
            LayoutElement::Rectangle
            | LayoutElement::Text
            | LayoutElement::Stretch
            | LayoutElement::Button
            | LayoutElement::CheckBox
            | LayoutElement::Switch
            | LayoutElement::ComboBox
            | LayoutElement::Slider
            | LayoutElement::SpinBox
            | LayoutElement::LineEdit
            | LayoutElement::TextEdit
            | LayoutElement::Image
            | LayoutElement::TouchArea
            | LayoutElement::Path => {}
        }
    }

    fn apply_scroll_layout(&self, placements: &mut [LayoutPlacement]) {
        let by_id: HashMap<&str, &LayoutNode> = self
            .nodes
            .iter()
            .map(|node| (node.id.as_str(), node))
            .collect();
        let rects: HashMap<String, LayoutRect> = placements
            .iter()
            .map(|placement| (placement.id.clone(), placement.rect))
            .collect();
        for placement in placements.iter_mut() {
            let mut current = by_id
                .get(placement.id.as_str())
                .and_then(|node| node.parent.as_deref());
            let mut clip = None;
            let mut offset = 0.0;
            while let Some(parent_id) = current {
                let Some(parent) = by_id.get(parent_id) else {
                    break;
                };
                if matches!(
                    parent.element,
                    LayoutElement::ScrollView | LayoutElement::ListView
                ) {
                    if let Some(viewport) = rects.get(parent_id).copied() {
                        clip = clip
                            .and_then(|value: LayoutRect| value.intersection(viewport))
                            .or(Some(viewport));
                    }
                    offset += parent.properties.scroll_offset.unwrap_or(0.0).max(0.0);
                }
                current = parent.parent.as_deref();
            }
            if offset != 0.0 {
                placement.rect.top -= offset;
            }
            placement.clip = clip;
        }
    }

    fn is_full_surface_background(node: &LayoutNode) -> bool {
        matches!(
            node.element,
            LayoutElement::Rectangle | LayoutElement::Window
        ) && !node.interactive
            && node.z_index < 0
            && node.preferred_width.is_none()
            && node.preferred_height.is_none()
            && node.horizontal_stretch > 0.0
            && node.vertical_stretch > 0.0
    }

    fn layout_horizontal<'a>(
        &'a self,
        nodes: &[&'a LayoutNode],
        rect: LayoutRect,
        children: &HashMap<&str, Vec<&'a LayoutNode>>,
        placements: &mut Vec<LayoutPlacement>,
    ) {
        // Negative-z, stretch-to-both-axes Rectangle/Window children are
        // explicit background layers: paint them over the whole parent, but
        // keep them out of ordinary flow sizing.
        for node in nodes {
            if Self::is_full_surface_background(node) {
                self.layout_node(node, rect, children, placements);
            }
        }
        let fixed: f32 = nodes
            .iter()
            .filter(|node| !Self::is_full_surface_background(node))
            .map(|node| {
                if node.element == LayoutElement::Stretch && node.horizontal_stretch > 0.0 {
                    0.0
                } else {
                    node.preferred_width.unwrap_or(0.0)
                }
            })
            .sum();
        let stretch: f32 = nodes
            .iter()
            .filter(|node| !Self::is_full_surface_background(node))
            .map(|node| node.horizontal_stretch.max(0.0))
            .sum();
        let remaining = (rect.width - fixed).max(0.0);
        let mut left = rect.left;
        for node in nodes {
            if Self::is_full_surface_background(node) {
                continue;
            }
            let width = node
                .preferred_width
                .filter(|_| {
                    !(node.element == LayoutElement::Stretch && node.horizontal_stretch > 0.0)
                })
                .unwrap_or_else(|| {
                    if stretch > 0.0 {
                        remaining * node.horizontal_stretch.max(0.0) / stretch
                    } else {
                        0.0
                    }
                });
            let height = node
                .preferred_height
                .unwrap_or(rect.height)
                .min(rect.height);
            let child_rect = LayoutRect {
                left,
                top: rect.top,
                width: width.min((rect.left + rect.width - left).max(0.0)),
                height,
            };
            self.layout_node(node, child_rect, children, placements);
            left += width;
        }
    }

    fn layout_vertical<'a>(
        &'a self,
        nodes: &[&'a LayoutNode],
        rect: LayoutRect,
        children: &HashMap<&str, Vec<&'a LayoutNode>>,
        placements: &mut Vec<LayoutPlacement>,
        overflow: bool,
    ) {
        // Keep full-surface background layers out of vertical flow as well.
        for node in nodes {
            if Self::is_full_surface_background(node) {
                self.layout_node(node, rect, children, placements);
            }
        }
        let fixed: f32 = nodes
            .iter()
            .filter(|node| !Self::is_full_surface_background(node))
            .map(|node| {
                if node.element == LayoutElement::Stretch && node.vertical_stretch > 0.0 {
                    0.0
                } else {
                    node.preferred_height.unwrap_or(0.0)
                }
            })
            .sum();
        let stretch: f32 = nodes
            .iter()
            .filter(|node| !Self::is_full_surface_background(node))
            .map(|node| node.vertical_stretch.max(0.0))
            .sum();
        let remaining = (rect.height - fixed).max(0.0);
        let mut top = rect.top;
        for node in nodes {
            if Self::is_full_surface_background(node) {
                continue;
            }
            let height = node
                .preferred_height
                .filter(|_| {
                    !(node.element == LayoutElement::Stretch && node.vertical_stretch > 0.0)
                })
                .unwrap_or_else(|| {
                    if stretch > 0.0 {
                        remaining * node.vertical_stretch.max(0.0) / stretch
                    } else {
                        0.0
                    }
                });
            let width = node.preferred_width.unwrap_or(rect.width).min(rect.width);
            let child_rect = LayoutRect {
                left: rect.left,
                top,
                width,
                height: if overflow {
                    height
                } else {
                    height.min((rect.top + rect.height - top).max(0.0))
                },
            };
            self.layout_node(node, child_rect, children, placements);
            top += height;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(id: &str, parent: &str, order: u32, element: LayoutElement) -> LayoutNode {
        LayoutNode {
            id: id.into(),
            parent: Some(parent.into()),
            order,
            element,
            preferred_width: None,
            preferred_height: None,
            horizontal_stretch: 0.0,
            vertical_stretch: 0.0,
            interactive: false,
            z_index: 0,
            text: None,
            properties: LayoutProperties::default(),
        }
    }

    #[test]
    fn root_window_fills_output_and_stretch_places_preferred_child() {
        let mut row = node("row", "root", 0, LayoutElement::HorizontalBox);
        row.vertical_stretch = 1.0;
        let mut left = node("left", "row", 0, LayoutElement::Stretch);
        left.horizontal_stretch = 1.0;
        let mut card = node("card", "row", 1, LayoutElement::Rectangle);
        card.preferred_width = Some(200.0);
        card.preferred_height = Some(80.0);
        card.interactive = true;
        let tree = LayoutTree::new(vec![LayoutNode::window("root"), row, left, card]).unwrap();
        let snapshot = tree.layout((800, 480));
        assert_eq!(
            snapshot.root,
            LayoutRect {
                left: 0.0,
                top: 0.0,
                width: 800.0,
                height: 480.0
            }
        );
        let card = snapshot
            .placements
            .iter()
            .find(|node| node.id == "card")
            .unwrap();
        assert_eq!(card.rect.left, 600.0);
        assert_eq!(card.rect.top, 0.0);
        assert_eq!(card.rect.width, 200.0);
        assert_eq!(snapshot.hit_test(100.0, 100.0), None);
        assert_eq!(snapshot.hit_test(650.0, 20.0), Some("card"));
    }

    #[test]
    fn vertical_stretch_uses_remaining_height() {
        let mut top = node("top", "root", 0, LayoutElement::Rectangle);
        top.preferred_height = Some(40.0);
        let mut spacer = node("spacer", "root", 1, LayoutElement::Stretch);
        spacer.vertical_stretch = 1.0;
        let mut bottom = node("bottom", "root", 2, LayoutElement::Rectangle);
        bottom.preferred_height = Some(60.0);
        let tree = LayoutTree::new(vec![LayoutNode::window("root"), top, spacer, bottom]).unwrap();
        let snapshot = tree.layout((320, 240));
        let spacer = snapshot
            .placements
            .iter()
            .find(|node| node.id == "spacer")
            .unwrap();
        assert_eq!(spacer.rect.top, 40.0);
        assert_eq!(spacer.rect.height, 140.0);
    }

    #[test]
    fn scroll_view_overflow_clips_and_applies_offset() {
        let mut scroll = node("scroll", "root", 0, LayoutElement::ScrollView);
        scroll.preferred_width = Some(20.0);
        scroll.preferred_height = Some(4.0);
        scroll.interactive = true;
        scroll.properties.content_height = Some(12.0);
        scroll.properties.scroll_offset = Some(2.0);
        let mut first = node("first", "scroll", 0, LayoutElement::Text);
        first.preferred_height = Some(4.0);
        let mut second = node("second", "scroll", 1, LayoutElement::Text);
        second.preferred_height = Some(4.0);
        let tree =
            LayoutTree::new(vec![LayoutNode::window("root"), scroll, first, second]).unwrap();
        let snapshot = tree.layout((20, 10));
        let second = snapshot
            .placements
            .iter()
            .find(|item| item.id == "second")
            .unwrap();
        assert_eq!(second.rect.top, 2.0);
        assert_eq!(second.clip.unwrap().height, 4.0);
        assert!(snapshot.hit_test(2.0, 7.0).is_none());
    }

    #[test]
    fn full_surface_background_stays_out_of_flow_and_hit_testing() {
        let mut background = node("background", "root", 0, LayoutElement::Rectangle);
        background.horizontal_stretch = 1.0;
        background.vertical_stretch = 1.0;
        background.z_index = -100;
        let mut row = node("row", "root", 0, LayoutElement::HorizontalBox);
        row.preferred_height = Some(40.0);
        row.horizontal_stretch = 1.0;
        let mut button = node("button", "row", 0, LayoutElement::Rectangle);
        button.preferred_width = Some(100.0);
        button.preferred_height = Some(40.0);
        button.interactive = true;
        button.z_index = 1;
        let tree =
            LayoutTree::new(vec![LayoutNode::window("root"), background, row, button]).unwrap();
        let snapshot = tree.layout((320, 240));
        let background = snapshot
            .placements
            .iter()
            .find(|placement| placement.id == "background")
            .unwrap();
        assert_eq!(background.rect, snapshot.root);
        let row = snapshot
            .placements
            .iter()
            .find(|placement| placement.id == "row")
            .unwrap();
        assert_eq!(row.rect.top, 0.0);
        assert_eq!(row.rect.height, 40.0);
        assert_eq!(snapshot.hit_test(10.0, 10.0), Some("button"));
        assert_eq!(snapshot.hit_test(310.0, 230.0), None);
    }

    #[test]
    fn noninteractive_regions_pass_through() {
        let mut row = node("row", "root", 0, LayoutElement::HorizontalBox);
        row.vertical_stretch = 1.0;
        let mut underlay = node("underlay", "row", 0, LayoutElement::Rectangle);
        underlay.preferred_width = Some(100.0);
        underlay.preferred_height = Some(100.0);
        let mut overlay = node("overlay", "row", 1, LayoutElement::Rectangle);
        overlay.preferred_width = Some(100.0);
        overlay.preferred_height = Some(100.0);
        overlay.interactive = true;
        overlay.z_index = 10;
        let tree =
            LayoutTree::new(vec![LayoutNode::window("root"), row, underlay, overlay]).unwrap();
        let snapshot = tree.layout((200, 100));
        assert_eq!(snapshot.hit_test(50.0, 50.0), None);
        assert_eq!(snapshot.hit_test(150.0, 50.0), Some("overlay"));
    }

    #[test]
    fn pointer_policy_separates_consume_pass_through_and_observe() {
        let mut row = node("row", "root", 0, LayoutElement::HorizontalBox);
        row.horizontal_stretch = 1.0;
        row.vertical_stretch = 1.0;
        let mut consume = node("consume", "row", 0, LayoutElement::Button);
        consume.preferred_width = Some(100.0);
        consume.preferred_height = Some(100.0);
        consume.interactive = true;

        let mut pass_through = node("pass-through", "row", 1, LayoutElement::Rectangle);
        pass_through.preferred_width = Some(100.0);
        pass_through.preferred_height = Some(100.0);
        pass_through.interactive = true;
        pass_through.properties.pointer_policy = PointerPolicy::PassThrough;

        let mut observe = node("observe", "row", 2, LayoutElement::TouchArea);
        observe.preferred_width = Some(100.0);
        observe.preferred_height = Some(100.0);
        observe.interactive = true;
        observe.properties.pointer_policy = PointerPolicy::Observe;

        let tree = LayoutTree::new(vec![
            LayoutNode::window("root"),
            row,
            consume,
            pass_through,
            observe,
        ])
        .unwrap();
        let snapshot = tree.layout((300, 100));
        assert_eq!(
            snapshot.pointer_policy_at(50.0, 50.0),
            Some(PointerPolicy::Consume)
        );
        assert_eq!(snapshot.pointer_policy_at(150.0, 50.0), None);
        assert_eq!(
            snapshot.pointer_policy_at(250.0, 50.0),
            Some(PointerPolicy::Observe)
        );
        assert_eq!(snapshot.hit_test(150.0, 50.0), None);
    }
}
