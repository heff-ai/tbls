//! Go's `slices.SortFunc` (`slices/zsortanyfunc.go`, pattern-defeating quicksort), so that
//! elements that compare equal end up in the order Go leaves them (it is not stable, but it
//! is deterministic: `breakPatterns` seeds its xorshift with the length).

/// `slices.SortFunc(data, cmp)` with `less(a, b)` standing for `cmp(a, b) < 0`.
pub fn sort_func<T>(data: &mut [T], less: &impl Fn(&T, &T) -> bool) {
    let n = data.len();
    let limit = usize::BITS - n.leading_zeros();
    pdqsort(data, less, 0, n, limit);
}

fn lt<T>(d: &[T], less: &impl Fn(&T, &T) -> bool, i: usize, j: usize) -> bool {
    match (d.get(i), d.get(j)) {
        (Some(a), Some(b)) => less(a, b),
        _ => false,
    }
}

fn insertion_sort<T>(d: &mut [T], less: &impl Fn(&T, &T) -> bool, a: usize, b: usize) {
    for i in a + 1..b {
        let mut j = i;
        while j > a && lt(d, less, j, j - 1) {
            d.swap(j, j - 1);
            j -= 1;
        }
    }
}

fn sift_down<T>(d: &mut [T], less: &impl Fn(&T, &T) -> bool, lo: usize, hi: usize, first: usize) {
    let mut root = lo;
    loop {
        let mut child = 2 * root + 1;
        if child >= hi {
            break;
        }
        if child + 1 < hi && lt(d, less, first + child, first + child + 1) {
            child += 1;
        }
        if !lt(d, less, first + root, first + child) {
            return;
        }
        d.swap(first + root, first + child);
        root = child;
    }
}

fn heap_sort<T>(d: &mut [T], less: &impl Fn(&T, &T) -> bool, a: usize, b: usize) {
    let (first, lo, hi) = (a, 0, b - a);
    let mut i = (hi as isize - 1) / 2;
    while i >= 0 {
        sift_down(d, less, i as usize, hi, first);
        i -= 1;
    }
    let mut i = hi as isize - 1;
    while i >= 0 {
        d.swap(first, first + i as usize);
        sift_down(d, less, lo, i as usize, first);
        i -= 1;
    }
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum Hint {
    Unknown,
    Increasing,
    Decreasing,
}

fn pdqsort<T>(
    d: &mut [T],
    less: &impl Fn(&T, &T) -> bool,
    mut a: usize,
    mut b: usize,
    mut limit: u32,
) {
    const MAX_INSERTION: usize = 12;
    let (mut was_balanced, mut was_partitioned) = (true, true);
    loop {
        let length = b - a;
        if length <= MAX_INSERTION {
            insertion_sort(d, less, a, b);
            return;
        }
        if limit == 0 {
            heap_sort(d, less, a, b);
            return;
        }
        if !was_balanced {
            break_patterns(d, a, b);
            limit -= 1;
        }
        let (mut pivot, mut hint) = choose_pivot(d, less, a, b);
        if hint == Hint::Decreasing {
            reverse_range(d, a, b);
            pivot = (b - 1) - (pivot - a);
            hint = Hint::Increasing;
        }
        if was_balanced
            && was_partitioned
            && hint == Hint::Increasing
            && partial_insertion_sort(d, less, a, b)
        {
            return;
        }
        if a > 0 && !lt(d, less, a - 1, pivot) {
            a = partition_equal(d, less, a, b, pivot);
            continue;
        }
        let (mid, already) = partition(d, less, a, b, pivot);
        was_partitioned = already;
        let (left, right) = (mid - a, b - mid);
        let threshold = length / 8;
        if left < right {
            was_balanced = left >= threshold;
            pdqsort(d, less, a, mid, limit);
            a = mid + 1;
        } else {
            was_balanced = right >= threshold;
            pdqsort(d, less, mid + 1, b, limit);
            b = mid;
        }
    }
}

fn partition<T>(
    d: &mut [T],
    less: &impl Fn(&T, &T) -> bool,
    a: usize,
    b: usize,
    pivot: usize,
) -> (usize, bool) {
    d.swap(a, pivot);
    // `i` and `j` as Go's ints (j may become a - 1 >= 0 here, never negative).
    let (mut i, mut j) = (a as isize + 1, b as isize - 1);
    while i <= j && lt(d, less, i as usize, a) {
        i += 1;
    }
    while i <= j && !lt(d, less, j as usize, a) {
        j -= 1;
    }
    if i > j {
        d.swap(j as usize, a);
        return (j as usize, true);
    }
    d.swap(i as usize, j as usize);
    i += 1;
    j -= 1;
    loop {
        while i <= j && lt(d, less, i as usize, a) {
            i += 1;
        }
        while i <= j && !lt(d, less, j as usize, a) {
            j -= 1;
        }
        if i > j {
            break;
        }
        d.swap(i as usize, j as usize);
        i += 1;
        j -= 1;
    }
    d.swap(j as usize, a);
    (j as usize, false)
}

fn partition_equal<T>(
    d: &mut [T],
    less: &impl Fn(&T, &T) -> bool,
    a: usize,
    b: usize,
    pivot: usize,
) -> usize {
    d.swap(a, pivot);
    let (mut i, mut j) = (a as isize + 1, b as isize - 1);
    loop {
        while i <= j && !lt(d, less, a, i as usize) {
            i += 1;
        }
        while i <= j && lt(d, less, a, j as usize) {
            j -= 1;
        }
        if i > j {
            break;
        }
        d.swap(i as usize, j as usize);
        i += 1;
        j -= 1;
    }
    i as usize
}

fn partial_insertion_sort<T>(
    d: &mut [T],
    less: &impl Fn(&T, &T) -> bool,
    a: usize,
    b: usize,
) -> bool {
    const MAX_STEPS: usize = 5;
    const SHORTEST_SHIFTING: usize = 50;
    let mut i = a + 1;
    for _ in 0..MAX_STEPS {
        while i < b && !lt(d, less, i, i - 1) {
            i += 1;
        }
        if i == b {
            return true;
        }
        if b - a < SHORTEST_SHIFTING {
            return false;
        }
        d.swap(i, i - 1);
        if i - a >= 2 {
            let mut j = i - 1;
            while j >= 1 {
                if !lt(d, less, j, j - 1) {
                    break;
                }
                d.swap(j, j - 1);
                j -= 1;
            }
        }
        if b - i >= 2 {
            for j in i + 1..b {
                if !lt(d, less, j, j - 1) {
                    break;
                }
                d.swap(j, j - 1);
            }
        }
    }
    false
}

fn break_patterns<T>(d: &mut [T], a: usize, b: usize) {
    let length = b - a;
    if length >= 8 {
        let mut random = length as u64;
        let modulus = 1usize << (usize::BITS - length.leading_zeros());
        let mid = a + (length / 4) * 2;
        for idx in mid - 1..=mid + 1 {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            let mut other = (random as usize) & (modulus - 1);
            if other >= length {
                other -= length;
            }
            d.swap(idx, a + other);
        }
    }
}

fn choose_pivot<T>(
    d: &mut [T],
    less: &impl Fn(&T, &T) -> bool,
    a: usize,
    b: usize,
) -> (usize, Hint) {
    const SHORTEST_NINTHER: usize = 50;
    const MAX_SWAPS: usize = 4 * 3;
    let l = b - a;
    let mut swaps = 0;
    let (mut i, mut j, mut k) = (a + l / 4, a + l / 4 * 2, a + l / 4 * 3);
    if l >= 8 {
        if l >= SHORTEST_NINTHER {
            i = median(d, less, i - 1, i, i + 1, &mut swaps);
            j = median(d, less, j - 1, j, j + 1, &mut swaps);
            k = median(d, less, k - 1, k, k + 1, &mut swaps);
        }
        j = median(d, less, i, j, k, &mut swaps);
    }
    match swaps {
        0 => (j, Hint::Increasing),
        MAX_SWAPS => (j, Hint::Decreasing),
        _ => (j, Hint::Unknown),
    }
}

fn order2<T>(
    d: &[T],
    less: &impl Fn(&T, &T) -> bool,
    a: usize,
    b: usize,
    swaps: &mut usize,
) -> (usize, usize) {
    if lt(d, less, b, a) {
        *swaps += 1;
        return (b, a);
    }
    (a, b)
}

fn median<T>(
    d: &[T],
    less: &impl Fn(&T, &T) -> bool,
    a: usize,
    b: usize,
    c: usize,
    swaps: &mut usize,
) -> usize {
    let (a, b) = order2(d, less, a, b, swaps);
    let (b, c) = order2(d, less, b, c, swaps);
    let _ = c;
    let (_, b) = order2(d, less, a, b, swaps);
    b
}

fn reverse_range<T>(d: &mut [T], a: usize, b: usize) {
    if b > a {
        d.get_mut(a..b).map(<[T]>::reverse);
    }
}

#[cfg(test)]
mod tests {
    use super::sort_func;

    /// Orders Go 1.27.3's `slices.SortFunc` leaves for keys with many ties (each element
    /// is `(key, original index)`, sorted by key only); checked with `go run`.
    #[test]
    fn equal_keys_in_go_order() {
        let keys = [3u8, 1, 2, 1, 3, 2, 1, 3, 2, 1, 3, 2, 1, 3, 2, 1, 0, 0, 3, 1];
        let mut v: Vec<(u8, usize)> = keys.iter().copied().zip(0..).collect();
        sort_func(&mut v, &|a, b| a.0 < b.0);
        let idx: Vec<usize> = v.iter().map(|x| x.1).collect();
        assert_eq!(idx, GO_ORDER_20.to_vec());
        let mut w: Vec<(u8, usize)> = (0..64).map(|i| (((i * 7) % 5) as u8, i)).collect();
        sort_func(&mut w, &|a, b| a.0 < b.0);
        let idx: Vec<usize> = w.iter().map(|x| x.1).collect();
        assert_eq!(idx, GO_ORDER_64.to_vec());
        let mut z: Vec<(u8, usize)> = (0..200)
            .map(|i| (((i * i * 31 + 7) % 3) as u8, i))
            .collect();
        sort_func(&mut z, &|a, b| a.0 < b.0);
        let idx: Vec<usize> = z.iter().map(|x| x.1).collect();
        assert_eq!(idx, GO_ORDER_200.to_vec());
    }

    const GO_ORDER_20: [usize; 20] = [
        17, 16, 9, 1, 19, 3, 6, 15, 12, 5, 11, 8, 14, 2, 10, 13, 7, 0, 4, 18,
    ];
    const GO_ORDER_64: [usize; 64] = [
        45, 35, 60, 25, 30, 5, 55, 20, 40, 50, 10, 15, 0, 58, 18, 48, 8, 38, 53, 43, 63, 33, 13,
        23, 28, 3, 31, 16, 26, 1, 61, 56, 6, 21, 51, 11, 36, 46, 41, 54, 34, 29, 24, 14, 44, 59,
        39, 4, 19, 49, 9, 37, 52, 7, 27, 32, 22, 57, 47, 12, 2, 42, 62, 17,
    ];
    const GO_ORDER_200: [usize; 200] = [
        69, 198, 195, 3, 192, 189, 6, 186, 183, 9, 180, 177, 12, 174, 171, 15, 168, 165, 18, 162,
        159, 21, 156, 153, 24, 150, 147, 27, 144, 141, 30, 138, 135, 33, 132, 129, 36, 126, 123,
        39, 120, 117, 42, 114, 111, 45, 108, 105, 48, 102, 0, 51, 99, 96, 54, 93, 90, 57, 87, 84,
        60, 81, 78, 63, 75, 72, 66, 100, 134, 67, 70, 71, 65, 73, 74, 64, 76, 77, 62, 79, 80, 61,
        82, 83, 59, 85, 86, 58, 88, 89, 56, 91, 92, 55, 94, 95, 53, 97, 98, 52, 50, 101, 49, 103,
        104, 47, 106, 107, 46, 109, 110, 44, 112, 113, 43, 115, 116, 41, 118, 119, 40, 121, 122,
        38, 124, 125, 37, 127, 128, 35, 130, 131, 34, 133, 68, 32, 136, 137, 31, 139, 140, 29, 142,
        143, 28, 145, 146, 26, 148, 149, 25, 151, 152, 23, 154, 155, 22, 157, 158, 20, 160, 161,
        19, 163, 164, 17, 166, 167, 16, 169, 170, 14, 172, 173, 13, 175, 176, 11, 178, 179, 10,
        181, 182, 8, 184, 185, 7, 187, 188, 5, 190, 191, 4, 193, 194, 2, 196, 197, 1, 199,
    ];
}
