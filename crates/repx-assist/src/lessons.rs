//! What the larger model can learn from the person using it.
//!
//! Three things become lessons, all kept on this computer: names a person gave
//! or approved, conversations, and their documents. [`learn`] fine-tunes on them
//! with [`repx_slm::train`], then looks at a few sessions it must still handle
//! well. If it got worse at those, what it learned is thrown away.

use crate::knowledge;
use crate::talker::{written, Said};
use repx_core::Json;
use repx_slm::brain::Brain;
use repx_slm::train::{Learned, Lesson, Trainer};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

/// The most lessons kept; the oldest go first.
const MOST: usize = 1500;
/// The most learned from in one go, and the longest one, in tokens.
const AT_ONCE: usize = 60;
const LONGEST: usize = 900;
/// Layers that learn.
const LAYERS: usize = 4;
/// How much worse it may get at what it knew.
const SLACK: f32 = 1.04;

/// Sessions it has to go on handling, none of which it was taught.
const CHECKS: &str = include_str!("../../../knowledge/checks.jsonl");

#[derive(Clone, Debug, PartialEq)]
pub struct Kept {
    pub turns: Vec<(String, String)>,
    /// How much it counts: 1 if a person said it was right, less if nobody
    /// said anything, 0 if it was wrong.
    pub weight: f32,
    /// Whether the model has learned from it already.
    pub learned: bool,
}

static LIST: Mutex<Vec<Kept>> = Mutex::new(Vec::new());
static UNSAVED: AtomicBool = AtomicBool::new(false);

fn list() -> std::sync::MutexGuard<'static, Vec<Kept>> {
    LIST.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Keep a session to learn from. Returns its number, to rate it by.
pub fn keep(turns: Vec<(String, String)>, weight: f32) -> usize {
    let mut l = list();
    if l.len() >= MOST {
        l.remove(0);
    }
    l.push(Kept {
        turns,
        weight,
        learned: false,
    });
    UNSAVED.store(true, Ordering::Relaxed);
    l.len() - 1
}

/// A person said whether an answer was right.
pub fn rate(n: usize, good: bool) -> bool {
    let mut l = list();
    let Some(k) = l.get_mut(n) else { return false };
    k.weight = if good { 1.0 } else { 0.0 };
    k.learned = false;
    UNSAVED.store(true, Ordering::Relaxed);
    true
}

/// How many are waiting to be learned, and how many there are.
pub fn count() -> (usize, usize) {
    let l = list();
    (
        l.iter().filter(|k| !k.learned && k.weight > 0.0).count(),
        l.len(),
    )
}

pub fn take_unsaved() -> bool {
    UNSAVED.swap(false, Ordering::Relaxed)
}

pub fn export() -> String {
    let mut out = String::new();
    for k in list().iter() {
        let turns = k
            .turns
            .iter()
            .map(|t| Json::Array(vec![Json::str(t.0.clone()), Json::str(t.1.clone())]));
        let j = Json::Object(vec![
            ("weight".into(), Json::U64((k.weight * 100.0) as u64)),
            ("learned".into(), Json::Bool(k.learned)),
            ("turns".into(), Json::Array(turns.collect())),
        ]);
        out += &j.to_string();
        out.push('\n');
    }
    out
}

fn turns_of(j: &Json) -> Option<Vec<(String, String)>> {
    let one = |t: &Json| {
        Some((
            t.at(0)?.as_str()?.to_string(),
            t.at(1)?.as_str()?.to_string(),
        ))
    };
    j.as_array()?.iter().map(one).collect()
}

/// Bring back what [`export`] wrote, in place of what there is.
pub fn import(text: &str) {
    let each = text.lines().filter_map(|l| {
        let j = Json::parse(l).ok()?;
        Some(Kept {
            turns: turns_of(j.get("turns")?)?,
            weight: j.get("weight")?.as_u64()?.min(100) as f32 / 100.0,
            learned: j.get("learned")?.as_bool()?,
        })
    });
    *list() = each.take(MOST).collect();
}

pub fn clear() {
    list().clear();
    UNSAVED.store(true, Ordering::Relaxed);
}

fn lesson(b: &Brain, turns: &[(String, String)], weight: f32) -> Option<Lesson> {
    let said: Vec<Said> = turns.iter().filter_map(|(w, t)| Said::by(w, t)).collect();
    let system = &turns.iter().find(|t| t.0 == "system")?.1;
    let (mut ids, mut mine) = written(b, system, &said);
    if ids.len() > LONGEST {
        // The end is where the answer is; the beginning says who it is.
        let cut = ids.len() - LONGEST;
        let from = mine.iter().position(|m| *m).unwrap_or(0).min(80);
        ids.drain(from..from + cut);
        mine.drain(from..from + cut);
    }
    mine.iter()
        .any(|m| *m)
        .then_some(Lesson { ids, mine, weight })
}

/// How learning went.
#[derive(Clone, Debug)]
pub struct Outcome {
    pub lessons: usize,
    /// How surprised it was by the lessons, before and after.
    pub before: f32,
    pub after: f32,
    /// The same for what it must not forget.
    pub kept_before: f32,
    pub kept_after: f32,
    pub accepted: bool,
}

/// Learn from what is new, going over some of the old again. `tell` hears how
/// far it is and returns whether to go on; `None` if it was stopped or there
/// was nothing to learn. The model uses what it learned at once, if it is
/// accepted.
pub fn learn(b: &Brain, tell: &mut dyn FnMut(f32) -> bool) -> Option<Outcome> {
    let all: Vec<Kept> = list().iter().filter(|k| k.weight > 0.0).cloned().collect();
    let (mut new, mut old): (Vec<Kept>, Vec<Kept>) = all.into_iter().partition(|k| !k.learned);
    // What a person confirmed comes before what nobody commented on.
    new.sort_by(|x, y| y.weight.total_cmp(&x.weight));
    new.truncate(AT_ONCE * 2 / 3);
    let room = (AT_ONCE - new.len()).min(old.len()).min(new.len());
    let step = (old.len() / room.max(1)).max(1);
    let again: Vec<Kept> = old.drain(..).step_by(step).take(room).collect();
    let mut lessons: Vec<Lesson> = new
        .iter()
        .chain(&again)
        .filter_map(|k| lesson(b, &k.turns, k.weight))
        .collect();
    // Documents are read as they are: their words, not answers about them.
    let documents = knowledge::learned()
        .into_iter()
        .filter_map(|e| e.1.page.clone())
        .filter(|p| p.site() == "Your document");
    for p in documents.take(AT_ONCE / 4) {
        let mut ids = b
            .vocab
            .encode(&format!("{}\n\n{}", p.names[0], p.text), false);
        ids.truncate(LONGEST / 2);
        let mine = (0..ids.len()).map(|i| i > 0).collect();
        lessons.push(Lesson {
            ids,
            mine,
            weight: 0.3,
        });
    }
    if new.is_empty() && lessons.iter().all(|l| l.weight < 0.31) {
        return None;
    }
    let checks: Vec<Lesson> = CHECKS
        .lines()
        .filter_map(|l| lesson(b, &turns_of(&Json::parse(l).ok()?)?, 1.0))
        .collect();
    let start = b
        .learned()
        .map_or_else(|| Learned::new(b, LAYERS), |l| (*l).clone());
    let mut t = Trainer::new(b, start);
    // Reading the lessons takes most of the time, so it counts for most of the
    // way. What it must not forget is read first.
    let total = (lessons.len() + checks.len()) as f32;
    let checks = t.prepare(&checks, &mut |n| tell(0.6 * n as f32 / total))?;
    let done = checks.len();
    let reads = t.prepare(&lessons, &mut |n| tell(0.6 * (done + n) as f32 / total))?;
    let sample = &reads[..reads.len().min(16)];
    let (before, kept_before) = (t.surprise(sample), t.surprise(&checks));
    if !t.learn(&reads, 3, 4e-4, &mut |p, _| tell(0.62 + 0.36 * p)) {
        return None;
    }
    let (after, kept_after) = (t.surprise(sample), t.surprise(&checks));
    let accepted = after < before && (checks.is_empty() || kept_after <= kept_before * SLACK);
    let learned: Arc<Learned> = t.done();
    if accepted {
        b.set_learned(Some(learned));
    }
    for k in list()
        .iter_mut()
        .filter(|k| new.iter().any(|n| n.turns == k.turns))
    {
        k.learned = true;
    }
    UNSAVED.store(true, Ordering::Relaxed);
    tell(1.0);
    Some(Outcome {
        lessons: lessons.len(),
        before,
        after,
        kept_before,
        kept_after,
        accepted,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lessons_are_kept_rated_and_saved() {
        let say = |w: &str, t: &str| (w.to_string(), t.to_string());
        let n = keep(
            vec![
                say("system", "s"),
                say("user", "q\n\"x\""),
                say("assistant", "a"),
            ],
            0.3,
        );
        assert!(rate(n, true) && !rate(9999, true));
        assert!(count().0 >= 1);
        let saved = export();
        import(&format!("{saved}not json\n{{\"weight\":1}}\n"));
        assert_eq!(export(), saved);
        assert!(rate(n, false));
        assert_eq!(list()[n].weight, 0.0);
        clear();
        assert_eq!(count(), (0, 0));
    }
}
