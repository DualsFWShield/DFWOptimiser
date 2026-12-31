//! Avatar vectoriel HD animé d'**Opti** via `iced::widget::canvas`.
//!
//! Important (`iced_wgpu` 0.14) : `Frame::stroke` transforme les coordonnées du `Path` par
//! `frame.scale(scale)` mais laisse `stroke.width` en pixels écran. Toutes les épaisseurs de
//! trait passent donc par [`scaled_stroke_width`] pour garder des lignes fines et nettes à
//! toutes les tailles (44 px, 54 px, 60 px, etc.).

use crate::gui::opti::{OptiAnimState, OptiMood, OptiReaction};
use iced::border::Radius;
use iced::mouse;
use iced::widget::canvas::gradient::Linear;
use iced::widget::canvas::{self, Frame, Geometry, LineCap, LineJoin, Path, Stroke};
use iced::{Color, Element, Point, Radians, Rectangle, Renderer, Size, Theme, Vector};
use std::f32::consts::PI;

const MAX_EYE_OFFSET_X: f32 = 2.8;
const MAX_EYE_OFFSET_Y: f32 = 1.8;

#[derive(Debug, Default)]
pub struct OptiCanvasState {
    pub eye_offset_x: f32,
    pub eye_offset_y: f32,
    pub hovered: bool,
}

#[derive(Debug, Clone)]
pub struct OptiCanvas<M> {
    pub mood: OptiMood,
    pub anim: OptiAnimState,
    pub dark: bool,
    pub on_press: Option<M>,
    pub interactive_eyes: bool,
}

const fn hex_rgb(rgb: u32) -> Color {
    Color::from_rgb(
        ((rgb >> 16) & 0xFF) as f32 / 255.0,
        ((rgb >> 8) & 0xFF) as f32 / 255.0,
        (rgb & 0xFF) as f32 / 255.0,
    )
}

const fn hex_rgba(rgb: u32, a: f32) -> Color {
    Color::from_rgba(
        ((rgb >> 16) & 0xFF) as f32 / 255.0,
        ((rgb >> 8) & 0xFF) as f32 / 255.0,
        (rgb & 0xFF) as f32 / 255.0,
        a,
    )
}

struct MoodColors {
    body_top: Color,
    body_bot: Color,
    accent: Color,
    accent2: Color,
    visor_bg: Color,
    visor_border: Color,
    spark: Color,
}

fn mood_colors(mood: OptiMood, dark: bool) -> MoodColors {
    let (body_top, body_bot) = if dark {
        (hex_rgb(0x1E293B), hex_rgb(0x0F172A))
    } else {
        (hex_rgb(0x283548), hex_rgb(0x131C2B))
    };
    match mood {
        OptiMood::Happy => MoodColors {
            body_top,
            body_bot,
            accent: hex_rgb(0x38BDF8),
            accent2: hex_rgb(0x0EA5E9),
            visor_bg: hex_rgb(0x060B14),
            visor_border: hex_rgb(0x1E3A5F),
            spark: hex_rgb(0xE0F2FE),
        },
        OptiMood::Scanning => MoodColors {
            body_top,
            body_bot,
            accent: hex_rgb(0x38BDF8),
            accent2: hex_rgb(0x7DD3FC),
            visor_bg: hex_rgb(0x050C18),
            visor_border: hex_rgb(0x0EA5E9),
            spark: hex_rgb(0xBAE6FD),
        },
        OptiMood::Gaming => MoodColors {
            body_top: hex_rgb(0x1A2636),
            body_bot: hex_rgb(0x0B131E),
            accent: hex_rgb(0x4ADE80),
            accent2: hex_rgb(0x16A34A),
            visor_bg: hex_rgb(0x041309),
            visor_border: hex_rgb(0x166534),
            spark: hex_rgb(0xDCFCE7),
        },
        OptiMood::Proud => MoodColors {
            body_top,
            body_bot,
            accent: hex_rgb(0x4ADE80),
            accent2: hex_rgb(0x38BDF8),
            visor_bg: hex_rgb(0x060E14),
            visor_border: hex_rgb(0x1E3A5F),
            spark: hex_rgb(0xBBF7D0),
        },
        OptiMood::Alert => MoodColors {
            body_top: hex_rgb(0x28211B),
            body_bot: hex_rgb(0x14100B),
            accent: hex_rgb(0xF59E0B),
            accent2: hex_rgb(0xFBBF24),
            visor_bg: hex_rgb(0x140D04),
            visor_border: hex_rgb(0x92400E),
            spark: hex_rgb(0xFEF3C7),
        },
        OptiMood::Thinking => MoodColors {
            body_top: hex_rgb(0x221E33),
            body_bot: hex_rgb(0x110E1C),
            accent: hex_rgb(0xA855F7),
            accent2: hex_rgb(0x38BDF8),
            visor_bg: hex_rgb(0x0B0716),
            visor_border: hex_rgb(0x5B21B6),
            spark: hex_rgb(0xF3E8FF),
        },
        OptiMood::Sleepy => MoodColors {
            body_top: hex_rgb(0x1E2530),
            body_bot: hex_rgb(0x111722),
            accent: hex_rgb(0x94A3B8),
            accent2: hex_rgb(0x64748B),
            visor_bg: hex_rgb(0x090E17),
            visor_border: hex_rgb(0x334155),
            spark: hex_rgb(0xCBD5E1),
        },
    }
}

/// Convertit une épaisseur logique (repère 96×96) en épaisseur écran réelle pour `iced_wgpu`.
pub fn scaled_stroke_width(logical_width: f32, scale: f32) -> f32 {
    (logical_width * scale).max(0.75)
}

pub fn clamp_eye_offset(dx: f32, dy: f32, radius_hint: f32) -> (f32, f32) {
    let denom = radius_hint.max(24.0);
    let nx = (dx / denom).clamp(-1.0, 1.0);
    let ny = (dy / denom).clamp(-1.0, 1.0);
    (
        (nx * MAX_EYE_OFFSET_X).clamp(-MAX_EYE_OFFSET_X, MAX_EYE_OFFSET_X),
        (ny * MAX_EYE_OFFSET_Y).clamp(-MAX_EYE_OFFSET_Y, MAX_EYE_OFFSET_Y),
    )
}

fn rounded_rect(x: f32, y: f32, w: f32, h: f32, r: f32) -> Path {
    Path::rounded_rectangle(Point::new(x, y), Size::new(w, h), Radius::new(r))
}

fn stroke_round(color: Color, width: f32) -> Stroke<'static> {
    Stroke::default()
        .with_color(color)
        .with_width(width)
        .with_line_cap(LineCap::Round)
        .with_line_join(LineJoin::Round)
}

fn draw_sparkle(frame: &mut Frame, cx: f32, cy: f32, r: f32, color: Color) {
    let inner = r * 0.28;
    let p = Path::new(|b| {
        b.move_to(Point::new(cx, cy - r));
        b.line_to(Point::new(cx + inner, cy - inner));
        b.line_to(Point::new(cx + r, cy));
        b.line_to(Point::new(cx + inner, cy + inner));
        b.line_to(Point::new(cx, cy + r));
        b.line_to(Point::new(cx - inner, cy + inner));
        b.line_to(Point::new(cx - r, cy));
        b.line_to(Point::new(cx - inner, cy - inner));
        b.close();
    });
    frame.fill(&p, color);
}

#[allow(clippy::too_many_arguments)]
fn draw_round_eye(
    frame: &mut Frame,
    cx: f32,
    cy: f32,
    radius: f32,
    open_factor: f32,
    ex: f32,
    ey: f32,
    scale: f32,
    color: Color,
) {
    let open = open_factor.clamp(0.08, 1.0);
    let px = cx + ex * 0.65;
    let py = cy + ey * 0.65;
    if open <= 0.22 {
        let lid = Path::line(
            Point::new(cx - radius, cy + 0.5),
            Point::new(cx + radius, cy + 0.5),
        );
        frame.stroke(&lid, stroke_round(color, scaled_stroke_width(2.2, scale)));
        return;
    }
    if open > 0.96 {
        frame.fill(&Path::circle(Point::new(px, py), radius), color);
    } else {
        frame.with_save(|e| {
            e.translate(Vector::new(px, py));
            e.scale_nonuniform(Vector::new(1.0, open));
            e.fill(&Path::circle(Point::ORIGIN, radius), color);
        });
    }
    if open > 0.55 {
        let glint = Path::circle(
            Point::new(cx - 1.6 + ex * 0.95, cy - 1.9 + ey * 0.9),
            (radius * 0.32).max(1.1),
        );
        frame.fill(&glint, Color::WHITE);
    }
}

fn draw_arc_eye(frame: &mut Frame, cx: f32, cy: f32, w: f32, h: f32, color: Color, width: f32) {
    let p = Path::new(|b| {
        b.move_to(Point::new(cx - w, cy + 1.5));
        b.quadratic_curve_to(Point::new(cx, cy - h), Point::new(cx + w, cy + 1.5));
    });
    frame.stroke(&p, stroke_round(color, width));
}

impl<M: Clone + 'static> canvas::Program<M> for OptiCanvas<M> {
    type State = OptiCanvasState;

    fn update(
        &self,
        state: &mut Self::State,
        event: &canvas::Event,
        bounds: Rectangle,
        cursor: mouse::Cursor,
    ) -> Option<canvas::Action<M>> {
        match event {
            canvas::Event::Mouse(mouse::Event::CursorMoved { .. }) => {
                let was_hovered = state.hovered;
                state.hovered = cursor.is_over(bounds);
                let mut changed = was_hovered != state.hovered;

                if self.interactive_eyes {
                    if let Some(pos) = cursor.position() {
                        let center = bounds.center();
                        let (nx, ny) = clamp_eye_offset(
                            pos.x - center.x,
                            pos.y - center.y,
                            bounds.width.max(bounds.height) * 1.4,
                        );
                        if (nx - state.eye_offset_x).abs() > 0.08
                            || (ny - state.eye_offset_y).abs() > 0.08
                        {
                            state.eye_offset_x = nx;
                            state.eye_offset_y = ny;
                            changed = true;
                        }
                    } else if state.eye_offset_x.abs() > 0.05 || state.eye_offset_y.abs() > 0.05 {
                        state.eye_offset_x = 0.0;
                        state.eye_offset_y = 0.0;
                        changed = true;
                    }
                }
                if changed && !self.anim.enabled {
                    return Some(canvas::Action::request_redraw());
                }
                None
            }
            canvas::Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)) => {
                if cursor.is_over(bounds) {
                    if let Some(ref msg) = self.on_press {
                        return Some(canvas::Action::publish(msg.clone()).and_capture());
                    }
                }
                None
            }
            _ => None,
        }
    }

    fn mouse_interaction(
        &self,
        _state: &Self::State,
        bounds: Rectangle,
        cursor: mouse::Cursor,
    ) -> mouse::Interaction {
        if self.on_press.is_some() && cursor.is_over(bounds) {
            mouse::Interaction::Pointer
        } else {
            mouse::Interaction::default()
        }
    }

    fn draw(
        &self,
        state: &Self::State,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        let mut frame = Frame::new(renderer, bounds.size());
        let scale = (bounds.width.min(bounds.height) / 96.0).max(0.1);
        let sw = |w: f32| scaled_stroke_width(w, scale);
        let ox = (bounds.width - 96.0 * scale) * 0.5;
        let oy = (bounds.height - 96.0 * scale) * 0.5;
        let c = mood_colors(self.mood, self.dark);
        let t = if self.anim.enabled {
            self.anim.elapsed_secs
        } else {
            0.0
        };
        let rp = if self.anim.enabled {
            self.anim.reaction_progress.clamp(0.0, 1.0)
        } else {
            0.0
        };

        let float_y = if self.anim.enabled {
            match self.mood {
                OptiMood::Sleepy => (t * 1.2).sin() * 1.2,
                OptiMood::Gaming => (t * 3.6).sin() * 2.0,
                _ => (t * 2.2).sin() * 2.1,
            }
        } else {
            0.0
        };

        let reaction_y = match self.anim.reaction {
            OptiReaction::Poke => -(rp * PI).sin() * 6.0,
            OptiReaction::Celebrate => -(rp * 2.0 * PI).sin().abs() * 7.5,
            _ => 0.0,
        };
        let tilt = match self.anim.reaction {
            OptiReaction::Poke => (rp * PI * 2.0).sin() * 0.075,
            OptiReaction::Nudge => (rp * PI * 3.0).sin() * 0.085,
            _ => 0.0,
        };
        let antenna_sway = if self.anim.enabled {
            match self.mood {
                OptiMood::Alert => (t * 7.0).sin() * 0.09,
                OptiMood::Sleepy => 0.12 + (t * 0.9).sin() * 0.03,
                _ => (t * 2.0).sin() * 0.055,
            }
        } else {
            0.0
        };
        let ear_jitter = if self.anim.enabled && self.mood == OptiMood::Gaming {
            (t * 9.0).sin() * 0.65
        } else {
            0.0
        };

        let ex = if self.interactive_eyes {
            state.eye_offset_x
        } else {
            0.0
        };
        let ey = if self.interactive_eyes {
            state.eye_offset_y
        } else {
            0.0
        };
        let blink = if self.anim.enabled {
            self.anim.blink_amount
        } else {
            0.0
        };
        let is_wink = self.anim.reaction == OptiReaction::Poke && rp < 0.72;

        frame.with_save(|f| {
            f.translate(Vector::new(ox, oy));
            f.scale(scale);

            // Halo discret au survol
            if state.hovered {
                f.fill(
                    &Path::circle(Point::new(48.0, 49.0), 41.0),
                    Color { a: 0.10, ..c.accent },
                );
            }

            // Socle (stable pendant que la tête respire)
            let base = rounded_rect(35.0, 79.5, 26.0, 6.2, 3.1);
            f.fill(&base, c.body_top);
            f.stroke(&base, stroke_round(c.accent, sw(1.6)));

            // Ombre portée douce sous la tête
            f.with_save(|sh| {
                sh.translate(Vector::new(48.0, 78.2));
                sh.scale_nonuniform(Vector::new((20.0 - float_y * 0.5).max(12.0), 2.4));
                sh.fill(&Path::circle(Point::ORIGIN, 1.0), hex_rgba(0x000000, 0.22));
            });

            // Corps animé (respiration + réaction + tilt autour du centre)
            f.with_save(|body| {
                body.translate(Vector::new(48.0, 50.0 + float_y + reaction_y));
                if tilt.abs() > 0.001 {
                    body.rotate(Radians(tilt));
                }
                body.translate(Vector::new(-48.0, -50.0));

                // Antenne articulée
                body.with_save(|ant| {
                    ant.translate(Vector::new(48.0, 23.0));
                    ant.rotate(Radians(antenna_sway));
                    ant.translate(Vector::new(-48.0, -23.0));

                    let stem = Path::line(Point::new(48.0, 12.5), Point::new(48.0, 23.0));
                    ant.stroke(&stem, stroke_round(c.accent, sw(3.0)));

                    // Onde radar / alerte sur l'antenne
                    if matches!(self.mood, OptiMood::Scanning | OptiMood::Alert) {
                        let pulse = if self.anim.enabled {
                            (t * if self.mood == OptiMood::Alert { 2.4 } else { 1.4 }) % 1.0
                        } else {
                            0.35
                        };
                        ant.stroke(
                            &Path::circle(Point::new(48.0, 10.5), 5.6 + pulse * 8.5),
                            stroke_round(
                                Color {
                                    a: (1.0 - pulse) * 0.65,
                                    ..c.accent
                                },
                                sw(1.5),
                            ),
                        );
                    }

                    ant.fill(&Path::circle(Point::new(48.0, 10.5), 5.6), c.accent);
                    ant.fill(&Path::circle(Point::new(46.2, 8.6), 1.8), c.spark);
                });

                // Oreilles latérales fines
                let ear_l = rounded_rect(8.5, 40.5 + ear_jitter, 10.0, 21.0, 5.0);
                let ear_r = rounded_rect(77.5, 40.5 - ear_jitter, 10.0, 21.0, 5.0);
                body.fill(&ear_l, c.body_top);
                body.stroke(&ear_l, stroke_round(c.accent, sw(1.9)));
                body.fill(&ear_r, c.body_top);
                body.stroke(&ear_r, stroke_round(c.accent2, sw(1.9)));

                // Boîtier tête HD avec dégradé unique et reflet supérieur subtil
                let head_grad = Linear::new(Point::new(16.0, 23.0), Point::new(80.0, 77.0))
                    .add_stop(0.0, c.body_top)
                    .add_stop(1.0, c.body_bot);
                let border_grad = Linear::new(Point::new(16.0, 23.0), Point::new(80.0, 77.0))
                    .add_stop(0.0, c.accent)
                    .add_stop(1.0, c.accent2);
                let head = rounded_rect(16.0, 23.0, 64.0, 54.0, 20.0);
                body.fill(&head, head_grad);

                // Fin éclat supérieur sur la coque
                let top_sheen = rounded_rect(22.0, 25.5, 52.0, 9.0, 4.5);
                body.fill(&top_sheen, Color { a: 0.08, ..Color::WHITE });

                body.stroke(
                    &head,
                    Stroke {
                        style: canvas::Style::Gradient(border_grad.into()),
                        width: sw(2.6),
                        line_cap: LineCap::Round,
                        line_join: LineJoin::Round,
                        ..Stroke::default()
                    },
                );

                // Visière nette avec léger reflet verre diagonal
                let visor = rounded_rect(25.0, 34.0, 46.0, 29.0, 12.0);
                body.fill(&visor, c.visor_bg);
                let glass = Path::new(|b| {
                    b.move_to(Point::new(29.0, 35.5));
                    b.line_to(Point::new(42.0, 35.5));
                    b.line_to(Point::new(31.0, 61.5));
                    b.line_to(Point::new(27.0, 57.5));
                    b.close();
                });
                body.fill(&glass, Color { a: 0.055, ..Color::WHITE });
                body.stroke(&visor, stroke_round(c.visor_border, sw(1.3)));

                // Expressions faciales aux traits calibrés
                let open_l = 1.0 - blink;
                let open_r = if is_wink { 0.1 } else { 1.0 - blink };

                match self.mood {
                    OptiMood::Happy => {
                        draw_round_eye(body, 37.0, 47.0, 5.8, open_l, ex, ey, scale, c.accent);
                        draw_round_eye(body, 59.0, 47.0, 5.8, open_r, ex, ey, scale, c.accent);
                        let smile = Path::new(|b| {
                            b.move_to(Point::new(41.5, 56.5));
                            b.quadratic_curve_to(
                                Point::new(48.0, 62.0 + if is_wink { 1.5 } else { 0.0 }),
                                Point::new(54.5, 56.5),
                            );
                        });
                        body.stroke(&smile, stroke_round(c.accent, sw(2.2)));
                        let cheek_a = if is_wink { 0.50 } else { 0.30 };
                        body.fill(
                            &Path::circle(Point::new(29.5, 53.0), 2.3),
                            Color { a: cheek_a, ..c.accent },
                        );
                        body.fill(
                            &Path::circle(Point::new(66.5, 53.0), 2.3),
                            Color { a: cheek_a, ..c.accent },
                        );
                    }
                    OptiMood::Scanning => {
                        let scan_y = if self.anim.enabled {
                            48.5 + (t * 4.0).sin() * 10.0
                        } else {
                            48.5
                        };
                        body.stroke(
                            &Path::line(Point::new(27.0, scan_y), Point::new(69.0, scan_y)),
                            stroke_round(Color { a: 0.45, ..c.accent }, sw(1.5)),
                        );
                        let rc = Point::new(38.0 + ex * 0.35, 48.5 + ey * 0.35);
                        body.stroke(&Path::circle(rc, 7.2), stroke_round(c.accent, sw(1.8)));
                        body.fill(&Path::circle(rc, 2.5), c.accent2);
                        let sweep = if self.anim.enabled { t * 4.5 } else { -0.8 };
                        body.stroke(
                            &Path::line(
                                rc,
                                Point::new(rc.x + sweep.cos() * 7.0, rc.y + sweep.sin() * 7.0),
                            ),
                            stroke_round(c.spark, sw(1.5)),
                        );
                        let pulse_w = if self.anim.enabled {
                            5.5 + (t * 6.0).sin().abs() * 3.0
                        } else {
                            7.0
                        };
                        let data_box = rounded_rect(52.0, 44.0, 12.0, 9.0, 4.0);
                        body.fill(&data_box, Color { a: 0.9, ..c.accent });
                        body.fill(&rounded_rect(54.5, 46.5, pulse_w, 4.0, 2.0), c.visor_bg);
                    }
                    OptiMood::Gaming => {
                        let eye_l = Path::new(|b| {
                            b.move_to(Point::new(31.5 + ex * 0.4, 44.0 + ey * 0.4));
                            b.line_to(Point::new(43.5 + ex * 0.4, 48.0 + ey * 0.4));
                            b.line_to(Point::new(31.5 + ex * 0.4, 51.0 + ey * 0.4));
                            b.close();
                        });
                        let eye_r = Path::new(|b| {
                            b.move_to(Point::new(64.5 + ex * 0.4, 44.0 + ey * 0.4));
                            b.line_to(Point::new(52.5 + ex * 0.4, 48.0 + ey * 0.4));
                            b.line_to(Point::new(64.5 + ex * 0.4, 51.0 + ey * 0.4));
                            b.close();
                        });
                        body.fill(&eye_l, c.accent);
                        body.fill(&eye_r, c.accent);
                        let bolt_alpha = if self.anim.enabled {
                            0.68 + (t * 6.5).sin().abs() * 0.32
                        } else {
                            0.92
                        };
                        let bolt = Path::new(|b| {
                            b.move_to(Point::new(49.0, 36.5));
                            b.line_to(Point::new(44.2, 46.0));
                            b.line_to(Point::new(48.5, 46.0));
                            b.line_to(Point::new(46.5, 54.5));
                            b.line_to(Point::new(53.2, 44.0));
                            b.line_to(Point::new(49.0, 44.0));
                            b.close();
                        });
                        body.fill(&bolt, Color { a: bolt_alpha, ..c.accent });
                        let smile = Path::new(|b| {
                            b.move_to(Point::new(40.5, 57.5));
                            b.quadratic_curve_to(Point::new(48.0, 61.2), Point::new(55.5, 57.5));
                        });
                        body.stroke(&smile, stroke_round(c.accent, sw(2.1)));
                    }
                    OptiMood::Proud => {
                        draw_arc_eye(body, 37.0, 49.0, 5.6, 8.0, c.accent, sw(2.7));
                        draw_arc_eye(body, 59.0, 49.0, 5.6, 8.0, c.accent, sw(2.7));
                        let smile = Path::new(|b| {
                            b.move_to(Point::new(40.5, 54.5));
                            b.quadratic_curve_to(Point::new(48.0, 62.5), Point::new(55.5, 54.5));
                        });
                        body.stroke(&smile, stroke_round(c.accent2, sw(2.3)));
                        let star_r = if self.anim.enabled {
                            6.0 + (t * 4.5).sin() * 1.6
                        } else {
                            6.8
                        };
                        draw_sparkle(body, 77.0, 20.0, star_r, c.accent);
                    }
                    OptiMood::Alert => {
                        draw_round_eye(body, 37.0, 48.0, 5.0, open_l, ex * 0.6, ey * 0.6, scale, c.accent);
                        draw_round_eye(body, 59.0, 48.0, 5.0, open_r, ex * 0.6, ey * 0.6, scale, c.accent);
                        body.stroke(
                            &Path::line(Point::new(32.0, 40.0), Point::new(42.0, 42.5)),
                            stroke_round(c.accent2, sw(2.0)),
                        );
                        body.stroke(
                            &Path::line(Point::new(64.0, 40.0), Point::new(54.0, 42.5)),
                            stroke_round(c.accent2, sw(2.0)),
                        );
                        body.stroke(
                            &Path::line(Point::new(42.0, 57.5), Point::new(54.0, 57.5)),
                            stroke_round(c.accent, sw(2.0)),
                        );
                        body.fill(&Path::circle(Point::new(77.0, 22.0), 6.5), c.accent);
                        body.stroke(
                            &Path::line(Point::new(77.0, 17.8), Point::new(77.0, 22.0)),
                            stroke_round(c.visor_bg, sw(1.8)),
                        );
                        body.fill(&Path::circle(Point::new(77.0, 25.1), 1.2), c.visor_bg);
                    }
                    OptiMood::Thinking => {
                        let look_x = ex * 0.5 + 1.4;
                        let look_y = ey * 0.4 - 1.3;
                        draw_round_eye(body, 37.0, 45.5, 5.0, open_l, look_x, look_y, scale, c.accent);
                        draw_round_eye(body, 59.0, 45.5, 5.0, open_r, look_x, look_y, scale, c.accent2);
                        for i in 0..3 {
                            let phase = if self.anim.enabled {
                                ((t * 5.0) - i as f32 * 0.7).sin().max(0.0)
                            } else if i == 1 {
                                0.8
                            } else {
                                0.3
                            };
                            let px = 41.0 + i as f32 * 7.0;
                            let py = 56.5 - phase * 2.2;
                            body.fill(
                                &Path::circle(Point::new(px, py), 1.8 + phase * 0.45),
                                if i % 2 == 0 { c.accent } else { c.accent2 },
                            );
                        }
                    }
                    OptiMood::Sleepy => {
                        let lid_l = Path::new(|b| {
                            b.move_to(Point::new(31.5, 47.0));
                            b.quadratic_curve_to(Point::new(37.0, 50.2), Point::new(42.5, 47.0));
                        });
                        let lid_r = Path::new(|b| {
                            b.move_to(Point::new(53.5, 47.0));
                            b.quadratic_curve_to(Point::new(59.0, 50.2), Point::new(64.5, 47.0));
                        });
                        body.stroke(&lid_l, stroke_round(c.accent, sw(2.3)));
                        body.stroke(&lid_r, stroke_round(c.accent, sw(2.3)));
                        body.stroke(
                            &Path::line(Point::new(44.0, 57.0), Point::new(52.0, 57.0)),
                            stroke_round(c.accent2, sw(1.9)),
                        );
                        let drift = if self.anim.enabled { (t * 0.8) % 1.0 } else { 0.3 };
                        let z_alpha = (1.0 - drift).clamp(0.15, 0.85);
                        let z_color = Color { a: z_alpha, ..c.accent };
                        let zx = 73.0 + drift * 5.0;
                        let zy = 24.0 - drift * 10.0;
                        let z_path = Path::new(|b| {
                            b.move_to(Point::new(zx, zy));
                            b.line_to(Point::new(zx + 6.0, zy));
                            b.line_to(Point::new(zx, zy + 6.0));
                            b.line_to(Point::new(zx + 6.0, zy + 6.0));
                        });
                        body.stroke(&z_path, stroke_round(z_color, sw(1.5)));
                    }
                }
            });

            // Particules lors d'une célébration
            if self.anim.enabled && self.anim.reaction == OptiReaction::Celebrate {
                let alpha = (1.0 - rp).clamp(0.0, 1.0);
                let dist = 26.0 + rp * 20.0;
                let angles: [f32; 4] = [-2.35, -0.78, 0.55, 2.6];
                for (idx, a) in angles.iter().enumerate() {
                    let cx = 48.0 + (a + rp * 0.4).cos() * dist;
                    let cy = 42.0 + (a + rp * 0.4).sin() * dist * 0.82;
                    let col = if idx % 2 == 0 { c.accent } else { c.accent2 };
                    draw_sparkle(f, cx, cy, 5.0 * (1.0 - rp * 0.35), Color { a: alpha, ..col });
                }
            }
        });

        vec![frame.into_geometry()]
    }
}

pub fn animated_avatar<'a, M: Clone + 'static>(
    mood: OptiMood,
    anim: OptiAnimState,
    dark: bool,
    size: f32,
    interactive_eyes: bool,
    on_press: Option<M>,
) -> Element<'a, M> {
    iced::widget::canvas(OptiCanvas {
        mood,
        anim,
        dark,
        on_press,
        interactive_eyes,
    })
    .width(size)
    .height(size)
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stroke_width_scales_down_for_hd_sizes() {
        let scale_54 = 54.0 / 96.0;
        let w = scaled_stroke_width(2.6, scale_54);
        assert!(w > 1.2 && w < 1.8, "width was {w}");
        assert_eq!(scaled_stroke_width(1.0, 0.1), 0.75);
    }

    #[test]
    fn eye_offset_is_strictly_clamped() {
        let (x1, y1) = clamp_eye_offset(500.0, -500.0, 100.0);
        assert_eq!(x1, MAX_EYE_OFFSET_X);
        assert_eq!(y1, -MAX_EYE_OFFSET_Y);

        let (x2, y2) = clamp_eye_offset(0.0, 0.0, 100.0);
        assert_eq!(x2, 0.0);
        assert_eq!(y2, 0.0);

        let (x3, y3) = clamp_eye_offset(-999.0, 999.0, 0.0);
        assert_eq!(x3, -MAX_EYE_OFFSET_X);
        assert_eq!(y3, MAX_EYE_OFFSET_Y);
    }

    #[test]
    fn anim_state_blinks_expires_reactions_and_freezes_when_disabled() {
        let mut st = OptiAnimState::new(true);
        st.trigger(OptiReaction::Poke);
        assert_eq!(st.reaction, OptiReaction::Poke);
        assert!(st.is_high_rate(OptiMood::Happy));

        for _ in 0..25 {
            st.advance(0.05);
        }
        assert_eq!(st.reaction, OptiReaction::None);
        assert!(!st.is_high_rate(OptiMood::Happy));
        assert!(st.is_high_rate(OptiMood::Scanning));

        let mut max_blink = 0.0f32;
        for _ in 0..100 {
            st.advance(0.05);
            assert!((0.0..=1.0).contains(&st.blink_amount));
            max_blink = max_blink.max(st.blink_amount);
        }
        assert!(max_blink > 0.5, "Opti doit cligner naturellement");

        st.enabled = false;
        st.trigger(OptiReaction::Celebrate);
        st.advance(0.05);
        assert_eq!(st.reaction, OptiReaction::None);
        assert_eq!(st.blink_amount, 0.0);
        assert!(!st.is_high_rate(OptiMood::Scanning));
    }
}
