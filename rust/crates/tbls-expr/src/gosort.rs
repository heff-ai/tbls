//! Port of Go's `sort.Sort` (pattern-defeating quicksort, `zsortinterface.go`),
//! so that unstable orders of equal keys and the order in which `Less`
//! panics are identical. `slices.Sort` (used by `sort.Float64s`) runs the
//! same algorithm.

pub trait SortData {
    type E;
    fn len(&self) -> usize;
    fn less(&mut self, i: usize, j: usize) -> Result<bool, Self::E>;
    fn swap(&mut self, i: usize, j: usize);
}

pub fn sort<D: SortData>(data: &mut D) -> Result<(), D::E> {
    let n = data.len();
    if n <= 1 {
        return Ok(());
    }
    let limit = usize::BITS - n.leading_zeros();
    pdqsort(data, 0, n, limit as usize)
}

fn insertion_sort<D: SortData>(data: &mut D, a: usize, b: usize) -> Result<(), D::E> {
    for i in a + 1..b {
        let mut j = i;
        while j > a && data.less(j, j - 1)? {
            data.swap(j, j - 1);
            j -= 1;
        }
    }
    Ok(())
}

fn sift_down<D: SortData>(data: &mut D, lo: usize, hi: usize, first: usize) -> Result<(), D::E> {
    let mut root = lo;
    loop {
        let mut child = 2 * root + 1;
        if child >= hi {
            break;
        }
        if child + 1 < hi && data.less(first + child, first + child + 1)? {
            child += 1;
        }
        if !data.less(first + root, first + child)? {
            return Ok(());
        }
        data.swap(first + root, first + child);
        root = child;
    }
    Ok(())
}

fn heap_sort<D: SortData>(data: &mut D, a: usize, b: usize) -> Result<(), D::E> {
    let first = a;
    let lo = 0;
    let hi = b - a;
    let mut i = (hi as isize - 1) / 2;
    while i >= 0 {
        sift_down(data, i as usize, hi, first)?;
        i -= 1;
    }
    let mut i = hi as isize - 1;
    while i >= 0 {
        data.swap(first, first + i as usize);
        sift_down(data, lo, i as usize, first)?;
        i -= 1;
    }
    Ok(())
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum Hint {
    Unknown,
    Increasing,
    Decreasing,
}

fn pdqsort<D: SortData>(data: &mut D, a: usize, b: usize, limit: usize) -> Result<(), D::E> {
    const MAX_INSERTION: usize = 12;
    let (mut a, mut b, mut limit) = (a, b, limit);
    let mut was_balanced = true;
    let mut was_partitioned = true;
    loop {
        let length = b - a;
        if length <= MAX_INSERTION {
            return insertion_sort(data, a, b);
        }
        if limit == 0 {
            return heap_sort(data, a, b);
        }
        if !was_balanced {
            break_patterns(data, a, b);
            limit -= 1;
        }
        let (mut pivot, mut hint) = choose_pivot(data, a, b)?;
        if hint == Hint::Decreasing {
            reverse_range(data, a, b);
            pivot = (b - 1) - (pivot - a);
            hint = Hint::Increasing;
        }
        if was_balanced
            && was_partitioned
            && hint == Hint::Increasing
            && partial_insertion_sort(data, a, b)?
        {
            return Ok(());
        }
        if a > 0 && !data.less(a - 1, pivot)? {
            let mid = partition_equal(data, a, b, pivot)?;
            a = mid;
            continue;
        }
        let (mid, already) = partition(data, a, b, pivot)?;
        was_partitioned = already;
        let (left_len, right_len) = (mid - a, b - mid);
        let balance_threshold = length / 8;
        if left_len < right_len {
            was_balanced = left_len >= balance_threshold;
            pdqsort(data, a, mid, limit)?;
            a = mid + 1;
        } else {
            was_balanced = right_len >= balance_threshold;
            pdqsort(data, mid + 1, b, limit)?;
            b = mid;
        }
    }
}

fn partition<D: SortData>(
    data: &mut D,
    a: usize,
    b: usize,
    pivot: usize,
) -> Result<(usize, bool), D::E> {
    data.swap(a, pivot);
    let (mut i, mut j) = (a as isize + 1, b as isize - 1);
    while i <= j && data.less(i as usize, a)? {
        i += 1;
    }
    while i <= j && !data.less(j as usize, a)? {
        j -= 1;
    }
    if i > j {
        data.swap(j as usize, a);
        return Ok((j as usize, true));
    }
    data.swap(i as usize, j as usize);
    i += 1;
    j -= 1;
    loop {
        while i <= j && data.less(i as usize, a)? {
            i += 1;
        }
        while i <= j && !data.less(j as usize, a)? {
            j -= 1;
        }
        if i > j {
            break;
        }
        data.swap(i as usize, j as usize);
        i += 1;
        j -= 1;
    }
    data.swap(j as usize, a);
    Ok((j as usize, false))
}

fn partition_equal<D: SortData>(
    data: &mut D,
    a: usize,
    b: usize,
    pivot: usize,
) -> Result<usize, D::E> {
    data.swap(a, pivot);
    let (mut i, mut j) = (a as isize + 1, b as isize - 1);
    loop {
        while i <= j && !data.less(a, i as usize)? {
            i += 1;
        }
        while i <= j && data.less(a, j as usize)? {
            j -= 1;
        }
        if i > j {
            break;
        }
        data.swap(i as usize, j as usize);
        i += 1;
        j -= 1;
    }
    Ok(i as usize)
}

fn partial_insertion_sort<D: SortData>(data: &mut D, a: usize, b: usize) -> Result<bool, D::E> {
    const MAX_STEPS: usize = 5;
    const SHORTEST_SHIFTING: usize = 50;
    let mut i = a + 1;
    for _ in 0..MAX_STEPS {
        while i < b && !data.less(i, i - 1)? {
            i += 1;
        }
        if i == b {
            return Ok(true);
        }
        if b - a < SHORTEST_SHIFTING {
            return Ok(false);
        }
        data.swap(i, i - 1);
        if i - a >= 2 {
            let mut j = i - 1;
            while j >= 1 {
                if !data.less(j, j - 1)? {
                    break;
                }
                data.swap(j, j - 1);
                j -= 1;
            }
        }
        if b - i >= 2 {
            let mut j = i + 1;
            while j < b {
                if !data.less(j, j - 1)? {
                    break;
                }
                data.swap(j, j - 1);
                j += 1;
            }
        }
    }
    Ok(false)
}

fn break_patterns<D: SortData>(data: &mut D, a: usize, b: usize) {
    let length = b - a;
    if length >= 8 {
        let mut random = length as u64;
        let modulus = 1u64 << (u64::BITS - (length as u64).leading_zeros());
        let start = a + (length / 4) * 2 - 1;
        for idx in start..=a + (length / 4) * 2 + 1 {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            let mut other = (random & (modulus - 1)) as usize;
            if other >= length {
                other -= length;
            }
            data.swap(idx, a + other);
        }
    }
}

fn choose_pivot<D: SortData>(data: &mut D, a: usize, b: usize) -> Result<(usize, Hint), D::E> {
    const SHORTEST_NINTHER: usize = 50;
    const MAX_SWAPS: usize = 4 * 3;
    let l = b - a;
    let mut swaps = 0usize;
    let mut i = a + l / 4;
    let mut j = a + l / 4 * 2;
    let mut k = a + l / 4 * 3;
    if l >= 8 {
        if l >= SHORTEST_NINTHER {
            i = median_adjacent(data, i, &mut swaps)?;
            j = median_adjacent(data, j, &mut swaps)?;
            k = median_adjacent(data, k, &mut swaps)?;
        }
        j = median(data, i, j, k, &mut swaps)?;
    }
    Ok(match swaps {
        0 => (j, Hint::Increasing),
        MAX_SWAPS => (j, Hint::Decreasing),
        _ => (j, Hint::Unknown),
    })
}

fn order2<D: SortData>(
    data: &mut D,
    a: usize,
    b: usize,
    swaps: &mut usize,
) -> Result<(usize, usize), D::E> {
    if data.less(b, a)? {
        *swaps += 1;
        return Ok((b, a));
    }
    Ok((a, b))
}

fn median<D: SortData>(
    data: &mut D,
    a: usize,
    b: usize,
    c: usize,
    swaps: &mut usize,
) -> Result<usize, D::E> {
    let (a, b) = order2(data, a, b, swaps)?;
    let (b, c) = order2(data, b, c, swaps)?;
    let _ = c;
    let (_a, b) = order2(data, a, b, swaps)?;
    Ok(b)
}

fn median_adjacent<D: SortData>(data: &mut D, a: usize, swaps: &mut usize) -> Result<usize, D::E> {
    median(data, a - 1, a, a + 1, swaps)
}

fn reverse_range<D: SortData>(data: &mut D, a: usize, b: usize) {
    let (mut i, mut j) = (a, b - 1);
    while i < j {
        data.swap(i, j);
        i += 1;
        j -= 1;
    }
}

/// `sort.Float64s` / `slices.Sort` on float64 (NaNs first).
pub fn sort_floats(v: &mut [f64]) {
    struct F<'a>(&'a mut [f64]);
    impl SortData for F<'_> {
        type E = std::convert::Infallible;
        fn len(&self) -> usize {
            self.0.len()
        }
        fn less(&mut self, i: usize, j: usize) -> Result<bool, Self::E> {
            let (x, y) = (self.0[i], self.0[j]);
            Ok(x < y || (x.is_nan() && !y.is_nan()))
        }
        fn swap(&mut self, i: usize, j: usize) {
            self.0.swap(i, j);
        }
    }
    let mut f = F(v);
    let _ = sort(&mut f);
}
