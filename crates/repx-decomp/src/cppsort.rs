// Follows the classic (non-branchless) std::sort of LLVM's libc++
// (__algorithm/sort.h, partial_sort.h, make_heap.h, sort_heap.h,
// pop_heap.h, push_heap.h, sift_down.h; Apache-2.0 with LLVM exceptions),
// the C++ library the Ghidra 12.0.3 reference build links against.
//! `std::sort` as Ghidra's C++ runs it: not stable, so elements that
//! compare equal end up in an order only this exact algorithm reproduces.
//! Ghidra sorts with comparators that tie (term order, trial order), and
//! its output depends on where the ties land.

/// Sort `v` with the strict weak order `less`, as libc++'s `std::sort`.
pub fn sort<T: Clone, F: FnMut(&T, &T) -> bool>(v: &mut [T], mut less: F) {
    let n = v.len();
    if n == 0 {
        return;
    }
    let depth = 2 * (usize::BITS - 1 - n.leading_zeros()) as i64;
    introsort(v, 0, n, &mut less, depth, true);
}

fn sort3<T, F: FnMut(&T, &T) -> bool>(
    v: &mut [T],
    x: usize,
    y: usize,
    z: usize,
    c: &mut F,
) -> bool {
    if !c(&v[y], &v[x]) {
        if !c(&v[z], &v[y]) {
            return false;
        }
        v.swap(y, z);
        if c(&v[y], &v[x]) {
            v.swap(x, y);
        }
        return true;
    }
    if c(&v[z], &v[y]) {
        v.swap(x, z);
        return true;
    }
    v.swap(x, y);
    if c(&v[z], &v[y]) {
        v.swap(y, z);
    }
    true
}

fn sort4<T, F: FnMut(&T, &T) -> bool>(
    v: &mut [T],
    x1: usize,
    x2: usize,
    x3: usize,
    x4: usize,
    c: &mut F,
) {
    sort3(v, x1, x2, x3, c);
    if c(&v[x4], &v[x3]) {
        v.swap(x3, x4);
        if c(&v[x3], &v[x2]) {
            v.swap(x2, x3);
            if c(&v[x2], &v[x1]) {
                v.swap(x1, x2);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn sort5<T, F: FnMut(&T, &T) -> bool>(
    v: &mut [T],
    x1: usize,
    x2: usize,
    x3: usize,
    x4: usize,
    x5: usize,
    c: &mut F,
) {
    sort4(v, x1, x2, x3, x4, c);
    if c(&v[x5], &v[x4]) {
        v.swap(x4, x5);
        if c(&v[x4], &v[x3]) {
            v.swap(x3, x4);
            if c(&v[x3], &v[x2]) {
                v.swap(x2, x3);
                if c(&v[x2], &v[x1]) {
                    v.swap(x1, x2);
                }
            }
        }
    }
}

fn insertion_sort<T: Clone, F: FnMut(&T, &T) -> bool>(
    v: &mut [T],
    first: usize,
    last: usize,
    c: &mut F,
) {
    if first == last {
        return;
    }
    for i in first + 1..last {
        let mut j = i - 1;
        if c(&v[i], &v[j]) {
            let t = v[i].clone();
            let mut k = j;
            j = i;
            loop {
                v[j] = v[k].clone();
                j = k;
                if j == first {
                    break;
                }
                k -= 1;
                if !c(&t, &v[k]) {
                    break;
                }
            }
            v[j] = t;
        }
    }
}

/// libc++ relies on an element before `first` no greater than any in the
/// range; the bound check here only matters for an inconsistent order.
fn insertion_sort_unguarded<T: Clone, F: FnMut(&T, &T) -> bool>(
    v: &mut [T],
    first: usize,
    last: usize,
    c: &mut F,
) {
    if first == last {
        return;
    }
    for i in first + 1..last {
        let mut j = i - 1;
        if c(&v[i], &v[j]) {
            let t = v[i].clone();
            let mut k = j;
            j = i;
            loop {
                v[j] = v[k].clone();
                j = k;
                if k == 0 {
                    break;
                }
                k -= 1;
                if !c(&t, &v[k]) {
                    break;
                }
            }
            v[j] = t;
        }
    }
}

fn insertion_sort_incomplete<T: Clone, F: FnMut(&T, &T) -> bool>(
    v: &mut [T],
    first: usize,
    last: usize,
    c: &mut F,
) -> bool {
    match last - first {
        0 | 1 => return true,
        2 => {
            if c(&v[last - 1], &v[first]) {
                v.swap(first, last - 1);
            }
            return true;
        }
        3 => {
            sort3(v, first, first + 1, last - 1, c);
            return true;
        }
        4 => {
            sort4(v, first, first + 1, first + 2, last - 1, c);
            return true;
        }
        5 => {
            sort5(v, first, first + 1, first + 2, first + 3, last - 1, c);
            return true;
        }
        _ => {}
    }
    let mut j = first + 2;
    sort3(v, first, first + 1, j, c);
    let limit = 8;
    let mut count = 0;
    let mut i = j + 1;
    while i != last {
        if c(&v[i], &v[j]) {
            let t = v[i].clone();
            let mut k = j;
            j = i;
            loop {
                v[j] = v[k].clone();
                j = k;
                if j == first {
                    break;
                }
                k -= 1;
                if !c(&t, &v[k]) {
                    break;
                }
            }
            v[j] = t;
            count += 1;
            if count == limit {
                i += 1;
                return i == last;
            }
        }
        j = i;
        i += 1;
    }
    true
}

/// `__partition_with_equals_on_right`: the pivot's position, and whether
/// the range was already partitioned.
fn partition_right<T: Clone, F: FnMut(&T, &T) -> bool>(
    v: &mut [T],
    first0: usize,
    last0: usize,
    c: &mut F,
) -> (usize, bool) {
    let begin = first0;
    let end = last0;
    let (mut first, mut last) = (first0, last0);
    let pivot = v[first].clone();
    loop {
        first += 1;
        if first >= end || !c(&v[first], &pivot) {
            break;
        }
    }
    if begin == first - 1 {
        while first < last {
            last -= 1;
            if c(&v[last], &pivot) {
                break;
            }
        }
    } else {
        loop {
            if last == begin {
                break;
            }
            last -= 1;
            if c(&v[last], &pivot) {
                break;
            }
        }
    }
    let already = first >= last;
    while first < last {
        v.swap(first, last);
        loop {
            first += 1;
            if first >= end || !c(&v[first], &pivot) {
                break;
            }
        }
        loop {
            if last == begin {
                break;
            }
            last -= 1;
            if c(&v[last], &pivot) {
                break;
            }
        }
    }
    let pivot_pos = first - 1;
    if begin != pivot_pos {
        v[begin] = v[pivot_pos].clone();
    }
    v[pivot_pos] = pivot;
    (pivot_pos, already)
}

/// `__partition_with_equals_on_left`: the new start of the range.
fn partition_left<T: Clone, F: FnMut(&T, &T) -> bool>(
    v: &mut [T],
    first0: usize,
    last0: usize,
    c: &mut F,
) -> usize {
    let begin = first0;
    let end = last0;
    let (mut first, mut last) = (first0, last0);
    let pivot = v[first].clone();
    if c(&pivot, &v[last - 1]) {
        loop {
            first += 1;
            if first >= end || c(&pivot, &v[first]) {
                break;
            }
        }
    } else {
        loop {
            first += 1;
            if !(first < last && !c(&pivot, &v[first])) {
                break;
            }
        }
    }
    if first < last {
        loop {
            if last == begin {
                break;
            }
            last -= 1;
            if !c(&pivot, &v[last]) {
                break;
            }
        }
    }
    while first < last {
        v.swap(first, last);
        loop {
            first += 1;
            if first >= end || c(&pivot, &v[first]) {
                break;
            }
        }
        loop {
            if last == begin {
                break;
            }
            last -= 1;
            if !c(&pivot, &v[last]) {
                break;
            }
        }
    }
    let pivot_pos = first - 1;
    if begin != pivot_pos {
        v[begin] = v[pivot_pos].clone();
    }
    v[pivot_pos] = pivot;
    first
}

fn sift_down<T: Clone, F: FnMut(&T, &T) -> bool>(
    v: &mut [T],
    first: usize,
    c: &mut F,
    len: i64,
    mut start: i64,
) {
    let at = |k: i64| first + k as usize;
    let mut child = start;
    if len < 2 || (len - 2) / 2 < child {
        return;
    }
    child = 2 * child + 1;
    if child + 1 < len && c(&v[at(child)], &v[at(child + 1)]) {
        child += 1;
    }
    if c(&v[at(child)], &v[at(start)]) {
        return;
    }
    let top = v[at(start)].clone();
    loop {
        v[at(start)] = v[at(child)].clone();
        start = child;
        if (len - 2) / 2 < child {
            break;
        }
        child = 2 * child + 1;
        if child + 1 < len && c(&v[at(child)], &v[at(child + 1)]) {
            child += 1;
        }
        if c(&v[at(child)], &top) {
            break;
        }
    }
    v[at(start)] = top;
}

fn floyd_sift_down<T: Clone, F: FnMut(&T, &T) -> bool>(
    v: &mut [T],
    first: usize,
    c: &mut F,
    len: i64,
) -> usize {
    let mut hole = first;
    let mut child_i = first;
    let mut child: i64 = 0;
    loop {
        child_i += (child + 1) as usize;
        child = 2 * child + 1;
        if child + 1 < len && c(&v[child_i], &v[child_i + 1]) {
            child_i += 1;
            child += 1;
        }
        v[hole] = v[child_i].clone();
        hole = child_i;
        if child > (len - 2) / 2 {
            return hole;
        }
    }
}

fn sift_up<T: Clone, F: FnMut(&T, &T) -> bool>(
    v: &mut [T],
    first: usize,
    last0: usize,
    c: &mut F,
    mut len: i64,
) {
    if len > 1 {
        len = (len - 2) / 2;
        let mut ptr = first + len as usize;
        let mut last = last0 - 1;
        if c(&v[ptr], &v[last]) {
            let t = v[last].clone();
            loop {
                v[last] = v[ptr].clone();
                last = ptr;
                if len == 0 {
                    break;
                }
                len = (len - 1) / 2;
                ptr = first + len as usize;
                if !c(&v[ptr], &t) {
                    break;
                }
            }
            v[last] = t;
        }
    }
}

/// `__partial_sort(first, last, last)`: heap sort.
fn heap_sort<T: Clone, F: FnMut(&T, &T) -> bool>(
    v: &mut [T],
    first: usize,
    last: usize,
    c: &mut F,
) {
    let n = (last - first) as i64;
    if n > 1 {
        let mut start = (n - 2) / 2;
        while start >= 0 {
            sift_down(v, first, c, n, start);
            start -= 1;
        }
    }
    let mut end = last;
    let mut len = n;
    while len > 1 {
        let top = v[first].clone();
        let mut hole = floyd_sift_down(v, first, c, len);
        end -= 1;
        if hole == end {
            v[hole] = top;
        } else {
            v[hole] = v[end].clone();
            hole += 1;
            v[end] = top;
            sift_up(v, first, hole, c, (hole - first) as i64);
        }
        len -= 1;
    }
}

fn introsort<T: Clone, F: FnMut(&T, &T) -> bool>(
    v: &mut [T],
    mut first: usize,
    mut last: usize,
    c: &mut F,
    mut depth: i64,
    mut leftmost: bool,
) {
    const LIMIT: usize = 24;
    const NINTHER: usize = 128;
    loop {
        let len = last - first;
        match len {
            0 | 1 => return,
            2 => {
                if c(&v[last - 1], &v[first]) {
                    v.swap(first, last - 1);
                }
                return;
            }
            3 => {
                sort3(v, first, first + 1, last - 1, c);
                return;
            }
            4 => {
                sort4(v, first, first + 1, first + 2, last - 1, c);
                return;
            }
            5 => {
                sort5(v, first, first + 1, first + 2, first + 3, last - 1, c);
                return;
            }
            _ => {}
        }
        if len < LIMIT {
            if leftmost {
                insertion_sort(v, first, last, c);
            } else {
                insertion_sort_unguarded(v, first, last, c);
            }
            return;
        }
        if depth == 0 {
            heap_sort(v, first, last, c);
            return;
        }
        depth -= 1;
        let half = len / 2;
        if len > NINTHER {
            sort3(v, first, first + half, last - 1, c);
            sort3(v, first + 1, first + (half - 1), last - 2, c);
            sort3(v, first + 2, first + (half + 1), last - 3, c);
            sort3(v, first + (half - 1), first + half, first + (half + 1), c);
            v.swap(first, first + half);
        } else {
            sort3(v, first + half, first, last - 1, c);
        }
        if !leftmost && !c(&v[first - 1], &v[first]) {
            first = partition_left(v, first, last, c);
            continue;
        }
        let (i, already) = partition_right(v, first, last, c);
        if already {
            let fs = insertion_sort_incomplete(v, first, i, c);
            if insertion_sort_incomplete(v, i + 1, last, c) {
                if fs {
                    return;
                }
                last = i;
                continue;
            } else if fs {
                first = i + 1;
                continue;
            }
        }
        introsort(v, first, i, c, depth, leftmost);
        leftmost = false;
        first = i + 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sorts_like_any_sort_on_distinct_keys() {
        let mut seed = 12345u64;
        for n in 0..300 {
            let mut v: Vec<u64> = (0..n)
                .map(|_| {
                    seed = seed
                        .wrapping_mul(6364136223846793005)
                        .wrapping_add(1442695040888963407);
                    seed >> 33
                })
                .collect();
            let mut w = v.clone();
            sort(&mut v, |a, b| a < b);
            w.sort();
            assert_eq!(v, w);
        }
    }
}
