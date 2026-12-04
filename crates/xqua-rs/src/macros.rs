//! Declarative simulation entry points and deterministic combinators.
//! Zero Cargo dependencies. Expansions draw nothing from `SimRng`.

#[doc(hidden)]
pub mod __macro_support {
    use std::{future::Future, panic::AssertUnwindSafe, sync::Mutex};

    use crate::{
        banner::ReproBanner,
        driver::DriverError,
        entropy::{CampaignSeeds, ParseSeedError, RngTraceLog, RngTraceMode, SimSeed},
        kernel::{SimConfig, SimKernel},
    };

    static SEED_ENV_LOCK: Mutex<()> = Mutex::new(());

    pub fn env_lock() -> std::sync::MutexGuard<'static, ()> {
        SEED_ENV_LOCK.lock().unwrap_or_else(|err| err.into_inner())
    }

    /// Stateless SplitMix64 finalizer. Does not touch `SimRng` or `RngTraceLog`.
    pub const fn splitmix64_select_offset(seed: u64, round: u64, branches: usize) -> usize {
        let mut z = seed ^ round.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        let mixed = z ^ (z >> 31);
        let n = if branches == 0 { 1 } else { branches };
        (mixed as usize) % n
    }

    pub fn current_select_seed() -> u64 {
        crate::SimHandle::try_current()
            .map(|handle| handle.seed().0)
            .unwrap_or(0)
    }

    #[derive(Clone, Debug)]
    pub struct MacroSimOptions {
        pub suite: &'static str,
        pub seed: Option<u64>,
        pub seeds: usize,
        pub nodes: usize,
        pub time_limit_ns: Option<u64>,
        pub check_determinism: bool,
    }

    impl Default for MacroSimOptions {
        fn default() -> Self {
            Self {
                suite: "unit",
                seed: None,
                seeds: 1,
                nodes: 1,
                time_limit_ns: None,
                check_determinism: false,
            }
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    pub enum MacroRunError {
        InvalidSeed(ParseSeedError),
        InvalidConfig(&'static str),
        DriverFailure {
            banner: Box<ReproBanner>,
            source: DriverError,
        },
        SetupPanicked {
            banner: Box<ReproBanner>,
            message: String,
        },
        KimojioMainPanicked {
            banner: Box<ReproBanner>,
            message: String,
        },
        Nondeterminism {
            banner: Box<ReproBanner>,
            detail: String,
        },
    }

    impl std::fmt::Display for MacroRunError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                Self::InvalidSeed(err) => write!(f, "xqua_sim invalid XQUA_SIM_SEED: {err}"),
                Self::InvalidConfig(message) => f.write_str(message),
                Self::DriverFailure { banner, source } => write!(f, "{banner}: {source}"),
                Self::SetupPanicked { banner, message } => write!(f, "{banner}: {message}"),
                Self::KimojioMainPanicked { banner, message } => write!(f, "{banner}: {message}"),
                Self::Nondeterminism { banner, detail } => write!(f, "{banner}: {detail}"),
            }
        }
    }

    impl std::error::Error for MacroRunError {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            match self {
                Self::InvalidSeed(err) => Some(err),
                Self::DriverFailure { source, .. } => Some(source),
                _ => None,
            }
        }
    }

    pub trait SimTestTerminal {
        fn finish_sim_test(self);
    }

    impl SimTestTerminal for () {
        fn finish_sim_test(self) {}
    }

    impl<T, E> SimTestTerminal for Result<T, E>
    where
        E: std::fmt::Display,
    {
        fn finish_sim_test(self) {
            if let Err(err) = self {
                panic!("{err}");
            }
        }
    }

    pub fn resolve_macro_seed(explicit: Option<u64>) -> Result<SimSeed, ParseSeedError> {
        match std::env::var(crate::DEFAULT_SEED_ENV) {
            Ok(raw) => SimSeed::parse_str(&raw),
            Err(std::env::VarError::NotPresent) => Ok(SimSeed(explicit.unwrap_or(1))),
            Err(std::env::VarError::NotUnicode(_)) => Err(ParseSeedError {
                message: format!("{} is not unicode", crate::DEFAULT_SEED_ENV),
            }),
        }
    }

    pub fn run_std_sim<F, Fut, T>(opts: MacroSimOptions, body: F) -> Result<T, MacroRunError>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = T> + 'static,
        T: PartialEq + 'static,
    {
        let _guard = env_lock();
        run_std_sim_inner(opts, body)
    }

    pub fn run_std_sim_inner<F, Fut, T>(
        opts: MacroSimOptions,
        mut body: F,
    ) -> Result<T, MacroRunError>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = T> + 'static,
        T: PartialEq + 'static,
    {
        run_checked(&opts, None, |kernel, seed, idx| {
            drive_std(kernel, &opts, seed, idx, &mut body)
        })
    }

    #[cfg(feature = "tokio_shim")]
    pub fn run_tokio_shim_sim<F, Fut, T>(opts: MacroSimOptions, body: F) -> Result<T, MacroRunError>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = T> + 'static,
        T: PartialEq + 'static,
    {
        let _guard = env_lock();
        run_tokio_shim_sim_inner(opts, body)
    }

    #[cfg(feature = "tokio_shim")]
    pub fn run_tokio_shim_sim_inner<F, Fut, T>(
        opts: MacroSimOptions,
        mut body: F,
    ) -> Result<T, MacroRunError>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = T> + 'static,
        T: PartialEq + 'static,
    {
        run_checked(&opts, None, |kernel, seed, idx| {
            let budget = crate::tokio_shim::TokioShimConfig::new(seed)
                .max_poll_budget
                .max(1);
            kernel.executor.set_poll_budget(budget);
            kernel.config.poll_budget_per_step = budget;
            drive_std(kernel, &opts, seed, idx, &mut body)
        })
    }

    #[cfg(feature = "kimojio_shim")]
    pub fn run_kimojio_shim_sim<F, Fut, T>(
        opts: MacroSimOptions,
        thread_index: u8,
        body: F,
    ) -> Result<Option<T>, MacroRunError>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = T> + 'static,
        T: PartialEq + 'static,
    {
        let _guard = env_lock();
        run_kimojio_shim_sim_inner(opts, thread_index, body)
    }

    #[cfg(feature = "kimojio_shim")]
    pub fn run_kimojio_shim_sim_inner<F, Fut, T>(
        opts: MacroSimOptions,
        thread_index: u8,
        mut body: F,
    ) -> Result<Option<T>, MacroRunError>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = T> + 'static,
        T: PartialEq + 'static,
    {
        run_checked(&opts, None, |kernel, seed, idx| {
            drive_kimojio(kernel, &opts, seed, idx, thread_index, &mut body)
        })
    }

    fn run_checked<T, D>(
        opts: &MacroSimOptions,
        poll_budget: Option<u32>,
        mut drive: D,
    ) -> Result<T, MacroRunError>
    where
        T: PartialEq,
        D: FnMut(&mut SimKernel, SimSeed, usize) -> Result<T, MacroRunError>,
    {
        validate_opts(opts)?;
        let seeds = seed_schedule(opts)?;
        let mut last = None;
        for (idx, seed) in seeds.into_iter().enumerate() {
            let mode = if opts.check_determinism {
                RngTraceLog::new_record().into_mode()
            } else {
                RngTraceMode::Disabled
            };
            let mut kernel = build_kernel(seed, opts, mode, poll_budget);
            let value = drive(&mut kernel, seed, idx)?;
            if opts.check_determinism {
                let trace1 = kernel.rng_trace_snapshot();
                let verify = match RngTraceLog::new_verify_from(&trace1) {
                    Some(log) => log.into_mode(),
                    None => {
                        return Err(nondeterminism(
                            opts,
                            seed,
                            idx,
                            "output mismatch: record trace missing".to_string(),
                        ));
                    }
                };
                let mut kernel2 = build_kernel(seed, opts, verify, poll_budget);
                let value2 = drive(&mut kernel2, seed, idx)?;
                let trace2 = kernel2.rng_trace_snapshot();
                check_traces(opts, seed, idx, &trace1, &trace2, &value, &value2)?;
            }
            last = Some(value);
        }
        Ok(last.expect("seeds >= 1"))
    }

    fn validate_opts(opts: &MacroSimOptions) -> Result<(), MacroRunError> {
        if opts.seeds == 0 {
            return Err(MacroRunError::InvalidConfig("seeds must be >= 1"));
        }
        if opts.nodes == 0 {
            return Err(MacroRunError::InvalidConfig("nodes must be >= 1"));
        }
        if opts.time_limit_ns == Some(0) {
            return Err(MacroRunError::InvalidConfig("time_limit_ns must be >= 1"));
        }
        Ok(())
    }

    fn seed_schedule(opts: &MacroSimOptions) -> Result<Vec<SimSeed>, MacroRunError> {
        let root = resolve_macro_seed(opts.seed).map_err(MacroRunError::InvalidSeed)?;
        if opts.seeds == 1 {
            Ok(vec![root])
        } else {
            Ok(CampaignSeeds::new(root, opts.seeds).collect())
        }
    }

    fn sim_config(opts: &MacroSimOptions, poll_budget: Option<u32>) -> SimConfig {
        let mut config = SimConfig {
            nodes: opts.nodes,
            time_limit_ns: opts.time_limit_ns,
            check_determinism: opts.check_determinism,
            ..SimConfig::default()
        };
        if let Some(budget) = poll_budget {
            config.poll_budget_per_step = budget.max(1);
        }
        config
    }

    fn build_kernel(
        seed: SimSeed,
        opts: &MacroSimOptions,
        mode: RngTraceMode,
        poll_budget: Option<u32>,
    ) -> SimKernel {
        let config = sim_config(opts, poll_budget);
        let mut kernel = SimKernel::with_seed_and_config_traced(seed, config, mode);
        if let Some(budget) = poll_budget {
            kernel.executor.set_poll_budget(budget.max(1));
        }
        kernel
    }

    fn drive_std<F, Fut, T>(
        kernel: &mut SimKernel,
        opts: &MacroSimOptions,
        seed: SimSeed,
        idx: usize,
        body: &mut F,
    ) -> Result<T, MacroRunError>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = T> + 'static,
        T: 'static,
    {
        let setup = kernel.with_current(|| std::panic::catch_unwind(AssertUnwindSafe(body)));
        let fut = match setup {
            Ok(fut) => fut,
            Err(payload) => {
                return Err(setup_panicked(opts, seed, idx, panic_message(payload)));
            }
        };
        match kernel.try_block_on(fut) {
            Ok(value) => Ok(value),
            Err(source) => Err(driver_failure(opts, seed, idx, source)),
        }
    }

    #[cfg(feature = "kimojio_shim")]
    fn drive_kimojio<F, Fut, T>(
        kernel: &mut SimKernel,
        opts: &MacroSimOptions,
        seed: SimSeed,
        idx: usize,
        thread_index: u8,
        body: &mut F,
    ) -> Result<Option<T>, MacroRunError>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = T> + 'static,
        T: 'static,
    {
        let setup = kernel.with_current(|| std::panic::catch_unwind(AssertUnwindSafe(body)));
        let fut = match setup {
            Ok(fut) => fut,
            Err(payload) => {
                return Err(setup_panicked(opts, seed, idx, panic_message(payload)));
            }
        };
        match crate::kimojio_shim::run_on_node(
            kernel,
            crate::NodeId("n0".into()),
            thread_index,
            crate::kimojio_shim::Configuration::new(),
            fut,
        ) {
            Ok(None) => Ok(None),
            Ok(Some(Ok(value))) => Ok(Some(value)),
            Ok(Some(Err(message))) => Err(kimojio_panicked(opts, seed, idx, message)),
            Err(source) => Err(driver_failure(opts, seed, idx, source)),
        }
    }

    fn check_traces<T: PartialEq>(
        opts: &MacroSimOptions,
        seed: SimSeed,
        idx: usize,
        trace1: &RngTraceLog,
        trace2: &RngTraceLog,
        left: &T,
        right: &T,
    ) -> Result<(), MacroRunError> {
        if let Err(div) = trace2.finish_verify() {
            return Err(nondeterminism(
                opts,
                seed,
                idx,
                format!(
                    "RngDivergence {{ draw_index: {}, expected_word: {:?}, observed_word: {:?} }}",
                    div.draw_index, div.expected_word, div.observed_word
                ),
            ));
        }
        if trace1.digest_hex() != trace2.digest_hex() {
            return Err(nondeterminism(
                opts,
                seed,
                idx,
                format!(
                    "output mismatch: digest {} != {}",
                    trace1.digest_hex(),
                    trace2.digest_hex()
                ),
            ));
        }
        if left != right {
            return Err(nondeterminism(
                opts,
                seed,
                idx,
                "output mismatch".to_string(),
            ));
        }
        Ok(())
    }

    fn banner_for(opts: &MacroSimOptions, seed: SimSeed, idx: usize, fault: &str) -> ReproBanner {
        ReproBanner::xqua(seed, opts.suite, idx as u64, fault)
    }

    fn emit(banner: &ReproBanner) {
        eprintln!("{banner}");
    }

    fn fault_label(err: &DriverError) -> &'static str {
        match err {
            DriverError::TimeLimitExceeded(_) => "time_limit_exceeded",
            DriverError::TaskPanicked { .. } => "task_panicked",
            DriverError::SystemThreadForbidden => "system_thread_forbidden",
            DriverError::Custom(_) => "driver_error",
        }
    }

    fn driver_failure(
        opts: &MacroSimOptions,
        seed: SimSeed,
        idx: usize,
        source: DriverError,
    ) -> MacroRunError {
        let banner = banner_for(opts, seed, idx, fault_label(&source));
        emit(&banner);
        MacroRunError::DriverFailure {
            banner: Box::new(banner),
            source,
        }
    }

    fn setup_panicked(
        opts: &MacroSimOptions,
        seed: SimSeed,
        idx: usize,
        message: String,
    ) -> MacroRunError {
        let banner = banner_for(opts, seed, idx, "task_panicked");
        emit(&banner);
        MacroRunError::SetupPanicked {
            banner: Box::new(banner),
            message,
        }
    }

    #[cfg(feature = "kimojio_shim")]
    fn kimojio_panicked(
        opts: &MacroSimOptions,
        seed: SimSeed,
        idx: usize,
        message: String,
    ) -> MacroRunError {
        let banner = banner_for(opts, seed, idx, "task_panicked");
        emit(&banner);
        MacroRunError::KimojioMainPanicked {
            banner: Box::new(banner),
            message,
        }
    }

    fn nondeterminism(
        opts: &MacroSimOptions,
        seed: SimSeed,
        idx: usize,
        detail: String,
    ) -> MacroRunError {
        let banner = banner_for(opts, seed, idx, "nondeterminism_detected");
        emit(&banner);
        MacroRunError::Nondeterminism {
            banner: Box::new(banner),
            detail,
        }
    }

    fn panic_message(payload: Box<dyn std::any::Any + Send>) -> String {
        if let Some(message) = payload.downcast_ref::<&str>() {
            (*message).to_string()
        } else if let Some(message) = payload.downcast_ref::<String>() {
            message.clone()
        } else {
            "task panicked".to_string()
        }
    }
}

#[macro_export]
macro_rules! xqua_sim_test {
    ($($tt:tt)*) => {
        $crate::__xqua_sim_test_parse! {
            @parse
            meta: []
            runtime: std
            seed: { ::core::option::Option::None }
            seeds: { 1usize }
            nodes: { 1usize }
            time_limit: { ::core::option::Option::None }
            check: { false }
            $($tt)*
        }
    };
}

#[macro_export]
#[doc(hidden)]
macro_rules! __xqua_sim_test_parse {
    (@ret meta: [$($meta:tt)*] runtime: $rt:ident seed: { $($seed:tt)* } seeds: { $($seeds:tt)* } nodes: { $($nodes:tt)* } time_limit: { $($limit:tt)* } check: { $($check:tt)* } fn $name:ident async $body:block) => {
        $crate::__xqua_sim_test_emit! {meta: [$($meta)*] runtime: $rt seed: { $($seed)* } seeds: { $($seeds)* } nodes: { $($nodes)* } time_limit: { $($limit)* } check: { $($check)* } fn $name () async $body}
    };
    (@ret meta: [$($meta:tt)*] runtime: $rt:ident seed: { $($seed:tt)* } seeds: { $($seeds:tt)* } nodes: { $($nodes:tt)* } time_limit: { $($limit:tt)* } check: { $($check:tt)* } fn $name:ident $skip:tt $($rest:tt)*) => {
        $crate::__xqua_sim_test_parse! {@ret meta: [$($meta)*] runtime: $rt seed: { $($seed)* } seeds: { $($seeds)* } nodes: { $($nodes)* } time_limit: { $($limit)* } check: { $($check)* } fn $name $($rest)*}
    };
    (@parse meta: [$($meta:tt)*] runtime: $rt:ident seed: { $($seed:tt)* } seeds: { $($seeds:tt)* } nodes: { $($nodes:tt)* } time_limit: { $($limit:tt)* } check: { $($check:tt)* } #[$m:meta] $($rest:tt)*) => {
        $crate::__xqua_sim_test_parse! {@parse meta: [$($meta)* #[$m]] runtime: $rt seed: { $($seed)* } seeds: { $($seeds)* } nodes: { $($nodes)* } time_limit: { $($limit)* } check: { $($check)* } $($rest)*}
    };
    (@parse meta: [$($meta:tt)*] runtime: $rt:ident seed: { $($seed:tt)* } seeds: { $($seeds:tt)* } nodes: { $($nodes:tt)* } time_limit: { $($limit:tt)* } check: { $($check:tt)* } runtime = $new:ident, $($rest:tt)*) => {
        $crate::__xqua_sim_test_parse! {@parse meta: [$($meta)*] runtime: $new seed: { $($seed)* } seeds: { $($seeds)* } nodes: { $($nodes)* } time_limit: { $($limit)* } check: { $($check)* } $($rest)*}
    };
    (@parse meta: [$($meta:tt)*] runtime: $rt:ident seed: { $($seed:tt)* } seeds: { $($seeds:tt)* } nodes: { $($nodes:tt)* } time_limit: { $($limit:tt)* } check: { $($check:tt)* } seed = $new:expr_2021, $($rest:tt)*) => {
        $crate::__xqua_sim_test_parse! {@parse meta: [$($meta)*] runtime: $rt seed: { ::core::option::Option::Some($new) } seeds: { $($seeds)* } nodes: { $($nodes)* } time_limit: { $($limit)* } check: { $($check)* } $($rest)*}
    };
    (@parse meta: [$($meta:tt)*] runtime: $rt:ident seed: { $($seed:tt)* } seeds: { $($seeds:tt)* } nodes: { $($nodes:tt)* } time_limit: { $($limit:tt)* } check: { $($check:tt)* } seeds = $new:expr_2021, $($rest:tt)*) => {
        $crate::__xqua_sim_test_parse! {@parse meta: [$($meta)*] runtime: $rt seed: { $($seed)* } seeds: { $new } nodes: { $($nodes)* } time_limit: { $($limit)* } check: { $($check)* } $($rest)*}
    };
    (@parse meta: [$($meta:tt)*] runtime: $rt:ident seed: { $($seed:tt)* } seeds: { $($seeds:tt)* } nodes: { $($nodes:tt)* } time_limit: { $($limit:tt)* } check: { $($check:tt)* } nodes = $new:expr_2021, $($rest:tt)*) => {
        $crate::__xqua_sim_test_parse! {@parse meta: [$($meta)*] runtime: $rt seed: { $($seed)* } seeds: { $($seeds)* } nodes: { $new } time_limit: { $($limit)* } check: { $($check)* } $($rest)*}
    };
    (@parse meta: [$($meta:tt)*] runtime: $rt:ident seed: { $($seed:tt)* } seeds: { $($seeds:tt)* } nodes: { $($nodes:tt)* } time_limit: { $($limit:tt)* } check: { $($check:tt)* } time_limit_ns = $new:expr_2021, $($rest:tt)*) => {
        $crate::__xqua_sim_test_parse! {@parse meta: [$($meta)*] runtime: $rt seed: { $($seed)* } seeds: { $($seeds)* } nodes: { $($nodes)* } time_limit: { ::core::option::Option::Some($new) } check: { $($check)* } $($rest)*}
    };
    (@parse meta: [$($meta:tt)*] runtime: $rt:ident seed: { $($seed:tt)* } seeds: { $($seeds:tt)* } nodes: { $($nodes:tt)* } time_limit: { $($limit:tt)* } check: { $($check:tt)* } check_determinism = $new:expr_2021, $($rest:tt)*) => {
        $crate::__xqua_sim_test_parse! {@parse meta: [$($meta)*] runtime: $rt seed: { $($seed)* } seeds: { $($seeds)* } nodes: { $($nodes)* } time_limit: { $($limit)* } check: { $new } $($rest)*}
    };
    (@parse meta: [$($meta:tt)*] runtime: $rt:ident seed: { $($seed:tt)* } seeds: { $($seeds:tt)* } nodes: { $($nodes:tt)* } time_limit: { $($limit:tt)* } check: { $($check:tt)* } fn $name:ident () -> $($rest:tt)*) => {
        $crate::__xqua_sim_test_parse! {@ret meta: [$($meta)*] runtime: $rt seed: { $($seed)* } seeds: { $($seeds)* } nodes: { $($nodes)* } time_limit: { $($limit)* } check: { $($check)* } fn $name $($rest)*}
    };
    (@parse meta: [$($meta:tt)*] runtime: $rt:ident seed: { $($seed:tt)* } seeds: { $($seeds:tt)* } nodes: { $($nodes:tt)* } time_limit: { $($limit:tt)* } check: { $($check:tt)* } fn $name:ident () async $body:block) => {
        $crate::__xqua_sim_test_emit! {meta: [$($meta)*] runtime: $rt seed: { $($seed)* } seeds: { $($seeds)* } nodes: { $($nodes)* } time_limit: { $($limit)* } check: { $($check)* } fn $name () async $body}
    };
}

#[macro_export]
#[doc(hidden)]
macro_rules! __xqua_sim_test_emit {
    (meta: [$($meta:tt)*] runtime: std seed: { $($seed:tt)* } seeds: { $($seeds:tt)* } nodes: { $($nodes:tt)* } time_limit: { $($limit:tt)* } check: { $($check:tt)* } fn $name:ident () async $body:block) => {
        $($meta)*
        #[test]
        fn $name() {
            let __opts = $crate::macros::__macro_support::MacroSimOptions {
                suite: ::core::stringify!($name),
                seed: $($seed)*,
                seeds: $($seeds)*,
                nodes: $($nodes)*,
                time_limit_ns: $($limit)*,
                check_determinism: $($check)*,
            };
            let __value = $crate::macros::__macro_support::run_std_sim(__opts, || async $body)
                .unwrap_or_else(|__err| ::core::panic!("{}", __err));
            $crate::macros::__macro_support::SimTestTerminal::finish_sim_test(__value);
        }
    };
    (meta: [$($meta:tt)*] runtime: tokio_shim seed: { $($seed:tt)* } seeds: { $($seeds:tt)* } nodes: { $($nodes:tt)* } time_limit: { $($limit:tt)* } check: { $($check:tt)* } fn $name:ident () async $body:block) => {
        $($meta)*
        #[test]
        fn $name() {
            let __opts = $crate::macros::__macro_support::MacroSimOptions {
                suite: ::core::stringify!($name),
                seed: $($seed)*,
                seeds: $($seeds)*,
                nodes: $($nodes)*,
                time_limit_ns: $($limit)*,
                check_determinism: $($check)*,
            };
            let __value = $crate::macros::__macro_support::run_tokio_shim_sim(__opts, || async $body)
                .unwrap_or_else(|__err| ::core::panic!("{}", __err));
            $crate::macros::__macro_support::SimTestTerminal::finish_sim_test(__value);
        }
    };
    (meta: [$($meta:tt)*] runtime: kimojio_shim seed: { $($seed:tt)* } seeds: { $($seeds:tt)* } nodes: { $($nodes:tt)* } time_limit: { $($limit:tt)* } check: { $($check:tt)* } fn $name:ident () async $body:block) => {
        $($meta)*
        #[test]
        fn $name() {
            let __opts = $crate::macros::__macro_support::MacroSimOptions {
                suite: ::core::stringify!($name),
                seed: $($seed)*,
                seeds: $($seeds)*,
                nodes: $($nodes)*,
                time_limit_ns: $($limit)*,
                check_determinism: $($check)*,
            };
            let __value = $crate::macros::__macro_support::run_kimojio_shim_sim(__opts, 0, || async $body)
                .unwrap_or_else(|__err| ::core::panic!("{}", __err))
                .unwrap_or_else(|| {
                    ::core::panic!("xqua_sim kimojio main shut down before producing a value")
                });
            $crate::macros::__macro_support::SimTestTerminal::finish_sim_test(__value);
        }
    };
}

#[macro_export]
macro_rules! xqua_sim_main {
    ($($tt:tt)*) => {
        $crate::__xqua_sim_main_parse! {
            @parse
            runtime: std
            seed: { ::core::option::Option::None }
            seeds: { 1usize }
            nodes: { 1usize }
            time_limit: { ::core::option::Option::None }
            check: { false }
            vis: []
            $($tt)*
        }
    };
}

#[macro_export]
#[doc(hidden)]
macro_rules! __xqua_sim_main_parse {
    (@parse runtime: $rt:ident seed: { $($seed:tt)* } seeds: { $($seeds:tt)* } nodes: { $($nodes:tt)* } time_limit: { $($limit:tt)* } check: { $($check:tt)* } vis: [$($vis:tt)*] pub $($rest:tt)*) => {
        $crate::__xqua_sim_main_parse! {@parse runtime: $rt seed: { $($seed)* } seeds: { $($seeds)* } nodes: { $($nodes)* } time_limit: { $($limit)* } check: { $($check)* } vis: [pub] $($rest)*}
    };
    (@parse runtime: $rt:ident seed: { $($seed:tt)* } seeds: { $($seeds:tt)* } nodes: { $($nodes:tt)* } time_limit: { $($limit:tt)* } check: { $($check:tt)* } vis: [$($vis:tt)*] runtime = $new:ident, $($rest:tt)*) => {
        $crate::__xqua_sim_main_parse! {@parse runtime: $new seed: { $($seed)* } seeds: { $($seeds)* } nodes: { $($nodes)* } time_limit: { $($limit)* } check: { $($check)* } vis: [$($vis)*] $($rest)*}
    };
    (@parse runtime: $rt:ident seed: { $($seed:tt)* } seeds: { $($seeds:tt)* } nodes: { $($nodes:tt)* } time_limit: { $($limit:tt)* } check: { $($check:tt)* } vis: [$($vis:tt)*] seed = $new:expr_2021, $($rest:tt)*) => {
        $crate::__xqua_sim_main_parse! {@parse runtime: $rt seed: { ::core::option::Option::Some($new) } seeds: { $($seeds)* } nodes: { $($nodes)* } time_limit: { $($limit)* } check: { $($check)* } vis: [$($vis)*] $($rest)*}
    };
    (@parse runtime: $rt:ident seed: { $($seed:tt)* } seeds: { $($seeds:tt)* } nodes: { $($nodes:tt)* } time_limit: { $($limit:tt)* } check: { $($check:tt)* } vis: [$($vis:tt)*] seeds = $new:expr_2021, $($rest:tt)*) => {
        $crate::__xqua_sim_main_parse! {@parse runtime: $rt seed: { $($seed)* } seeds: { $new } nodes: { $($nodes)* } time_limit: { $($limit)* } check: { $($check)* } vis: [$($vis)*] $($rest)*}
    };
    (@parse runtime: $rt:ident seed: { $($seed:tt)* } seeds: { $($seeds:tt)* } nodes: { $($nodes:tt)* } time_limit: { $($limit:tt)* } check: { $($check:tt)* } vis: [$($vis:tt)*] nodes = $new:expr_2021, $($rest:tt)*) => {
        $crate::__xqua_sim_main_parse! {@parse runtime: $rt seed: { $($seed)* } seeds: { $($seeds)* } nodes: { $new } time_limit: { $($limit)* } check: { $($check)* } vis: [$($vis)*] $($rest)*}
    };
    (@parse runtime: $rt:ident seed: { $($seed:tt)* } seeds: { $($seeds:tt)* } nodes: { $($nodes:tt)* } time_limit: { $($limit:tt)* } check: { $($check:tt)* } vis: [$($vis:tt)*] time_limit_ns = $new:expr_2021, $($rest:tt)*) => {
        $crate::__xqua_sim_main_parse! {@parse runtime: $rt seed: { $($seed)* } seeds: { $($seeds)* } nodes: { $($nodes)* } time_limit: { ::core::option::Option::Some($new) } check: { $($check)* } vis: [$($vis)*] $($rest)*}
    };
    (@parse runtime: $rt:ident seed: { $($seed:tt)* } seeds: { $($seeds:tt)* } nodes: { $($nodes:tt)* } time_limit: { $($limit:tt)* } check: { $($check:tt)* } vis: [$($vis:tt)*] check_determinism = $new:expr_2021, $($rest:tt)*) => {
        $crate::__xqua_sim_main_parse! {@parse runtime: $rt seed: { $($seed)* } seeds: { $($seeds)* } nodes: { $($nodes)* } time_limit: { $($limit)* } check: { $new } vis: [$($vis)*] $($rest)*}
    };
    (@parse runtime: $rt:ident seed: { $($seed:tt)* } seeds: { $($seeds:tt)* } nodes: { $($nodes:tt)* } time_limit: { $($limit:tt)* } check: { $($check:tt)* } vis: [$($vis:tt)*] async $body:block) => {
        $crate::__xqua_sim_main_emit! {runtime: $rt seed: { $($seed)* } seeds: { $($seeds)* } nodes: { $($nodes)* } time_limit: { $($limit)* } check: { $($check)* } vis: [$($vis)*] async $body}
    };
}

#[macro_export]
#[doc(hidden)]
macro_rules! __xqua_sim_main_emit {
    (runtime: std seed: { $($seed:tt)* } seeds: { $($seeds:tt)* } nodes: { $($nodes:tt)* } time_limit: { $($limit:tt)* } check: { $($check:tt)* } vis: [$($vis:tt)*] async $body:block) => {
        $($vis)* fn main() {
            let __opts = $crate::macros::__macro_support::MacroSimOptions {
                suite: "main",
                seed: $($seed)*,
                seeds: $($seeds)*,
                nodes: $($nodes)*,
                time_limit_ns: $($limit)*,
                check_determinism: $($check)*,
            };
            let __value = $crate::macros::__macro_support::run_std_sim(__opts, || async $body)
                .unwrap_or_else(|__err| ::core::panic!("{}", __err));
            $crate::macros::__macro_support::SimTestTerminal::finish_sim_test(__value);
        }
    };
    (runtime: tokio_shim seed: { $($seed:tt)* } seeds: { $($seeds:tt)* } nodes: { $($nodes:tt)* } time_limit: { $($limit:tt)* } check: { $($check:tt)* } vis: [$($vis:tt)*] async $body:block) => {
        $($vis)* fn main() {
            let __opts = $crate::macros::__macro_support::MacroSimOptions {
                suite: "main",
                seed: $($seed)*,
                seeds: $($seeds)*,
                nodes: $($nodes)*,
                time_limit_ns: $($limit)*,
                check_determinism: $($check)*,
            };
            let __value = $crate::macros::__macro_support::run_tokio_shim_sim(__opts, || async $body)
                .unwrap_or_else(|__err| ::core::panic!("{}", __err));
            $crate::macros::__macro_support::SimTestTerminal::finish_sim_test(__value);
        }
    };
    (runtime: kimojio_shim seed: { $($seed:tt)* } seeds: { $($seeds:tt)* } nodes: { $($nodes:tt)* } time_limit: { $($limit:tt)* } check: { $($check:tt)* } vis: [$($vis:tt)*] async $body:block) => {
        $($vis)* fn main() {
            let __opts = $crate::macros::__macro_support::MacroSimOptions {
                suite: "main",
                seed: $($seed)*,
                seeds: $($seeds)*,
                nodes: $($nodes)*,
                time_limit_ns: $($limit)*,
                check_determinism: $($check)*,
            };
            let __value = $crate::macros::__macro_support::run_kimojio_shim_sim(__opts, 0, || async $body)
                .unwrap_or_else(|__err| ::core::panic!("{}", __err))
                .unwrap_or_else(|| {
                    ::core::panic!("xqua_sim kimojio main shut down before producing a value")
                });
            $crate::macros::__macro_support::SimTestTerminal::finish_sim_test(__value);
        }
    };
}
#[macro_export]
#[doc(hidden)]
macro_rules! __sim_join_n {
    ($f0:expr_2021 $(,)?) => {{
        let mut __futs = (::std::boxed::Box::pin($f0),);
        let mut __o0 = ::core::option::Option::None;
        ::core::future::poll_fn(|__cx| {
            if __o0.is_none() {
                if let ::core::task::Poll::Ready(__v) =
                    ::core::future::Future::poll(::core::pin::Pin::as_mut(&mut __futs.0), __cx)
                {
                    __o0 = ::core::option::Option::Some(__v);
                }
            }
            if __o0.is_some() {
                ::core::task::Poll::Ready((__o0.take().expect("sim_join slot"),))
            } else {
                ::core::task::Poll::Pending
            }
        })
        .await
    }};
    ($f0:expr_2021, $f1:expr_2021 $(,)?) => {{
        let mut __futs = (::std::boxed::Box::pin($f0), ::std::boxed::Box::pin($f1));
        let mut __o0 = ::core::option::Option::None;
        let mut __o1 = ::core::option::Option::None;
        ::core::future::poll_fn(|__cx| {
            if __o0.is_none() {
                if let ::core::task::Poll::Ready(__v) =
                    ::core::future::Future::poll(::core::pin::Pin::as_mut(&mut __futs.0), __cx)
                {
                    __o0 = ::core::option::Option::Some(__v);
                }
            }
            if __o1.is_none() {
                if let ::core::task::Poll::Ready(__v) =
                    ::core::future::Future::poll(::core::pin::Pin::as_mut(&mut __futs.1), __cx)
                {
                    __o1 = ::core::option::Option::Some(__v);
                }
            }
            if __o0.is_some() && __o1.is_some() {
                ::core::task::Poll::Ready((
                    __o0.take().expect("sim_join slot"),
                    __o1.take().expect("sim_join slot"),
                ))
            } else {
                ::core::task::Poll::Pending
            }
        })
        .await
    }};
    ($f0:expr_2021, $f1:expr_2021, $f2:expr_2021 $(,)?) => {{
        let mut __futs = (
            ::std::boxed::Box::pin($f0),
            ::std::boxed::Box::pin($f1),
            ::std::boxed::Box::pin($f2),
        );
        let mut __o0 = ::core::option::Option::None;
        let mut __o1 = ::core::option::Option::None;
        let mut __o2 = ::core::option::Option::None;
        ::core::future::poll_fn(|__cx| {
            if __o0.is_none() {
                if let ::core::task::Poll::Ready(__v) =
                    ::core::future::Future::poll(::core::pin::Pin::as_mut(&mut __futs.0), __cx)
                {
                    __o0 = ::core::option::Option::Some(__v);
                }
            }
            if __o1.is_none() {
                if let ::core::task::Poll::Ready(__v) =
                    ::core::future::Future::poll(::core::pin::Pin::as_mut(&mut __futs.1), __cx)
                {
                    __o1 = ::core::option::Option::Some(__v);
                }
            }
            if __o2.is_none() {
                if let ::core::task::Poll::Ready(__v) =
                    ::core::future::Future::poll(::core::pin::Pin::as_mut(&mut __futs.2), __cx)
                {
                    __o2 = ::core::option::Option::Some(__v);
                }
            }
            if __o0.is_some() && __o1.is_some() && __o2.is_some() {
                ::core::task::Poll::Ready((
                    __o0.take().expect("sim_join slot"),
                    __o1.take().expect("sim_join slot"),
                    __o2.take().expect("sim_join slot"),
                ))
            } else {
                ::core::task::Poll::Pending
            }
        })
        .await
    }};
    ($f0:expr_2021, $f1:expr_2021, $f2:expr_2021, $f3:expr_2021 $(,)?) => {{
        let mut __futs = (
            ::std::boxed::Box::pin($f0),
            ::std::boxed::Box::pin($f1),
            ::std::boxed::Box::pin($f2),
            ::std::boxed::Box::pin($f3),
        );
        let mut __o0 = ::core::option::Option::None;
        let mut __o1 = ::core::option::Option::None;
        let mut __o2 = ::core::option::Option::None;
        let mut __o3 = ::core::option::Option::None;
        ::core::future::poll_fn(|__cx| {
            if __o0.is_none() {
                if let ::core::task::Poll::Ready(__v) =
                    ::core::future::Future::poll(::core::pin::Pin::as_mut(&mut __futs.0), __cx)
                {
                    __o0 = ::core::option::Option::Some(__v);
                }
            }
            if __o1.is_none() {
                if let ::core::task::Poll::Ready(__v) =
                    ::core::future::Future::poll(::core::pin::Pin::as_mut(&mut __futs.1), __cx)
                {
                    __o1 = ::core::option::Option::Some(__v);
                }
            }
            if __o2.is_none() {
                if let ::core::task::Poll::Ready(__v) =
                    ::core::future::Future::poll(::core::pin::Pin::as_mut(&mut __futs.2), __cx)
                {
                    __o2 = ::core::option::Option::Some(__v);
                }
            }
            if __o3.is_none() {
                if let ::core::task::Poll::Ready(__v) =
                    ::core::future::Future::poll(::core::pin::Pin::as_mut(&mut __futs.3), __cx)
                {
                    __o3 = ::core::option::Option::Some(__v);
                }
            }
            if __o0.is_some() && __o1.is_some() && __o2.is_some() && __o3.is_some() {
                ::core::task::Poll::Ready((
                    __o0.take().expect("sim_join slot"),
                    __o1.take().expect("sim_join slot"),
                    __o2.take().expect("sim_join slot"),
                    __o3.take().expect("sim_join slot"),
                ))
            } else {
                ::core::task::Poll::Pending
            }
        })
        .await
    }};
    ($f0:expr_2021, $f1:expr_2021, $f2:expr_2021, $f3:expr_2021, $f4:expr_2021 $(,)?) => {{
        let mut __futs = (
            ::std::boxed::Box::pin($f0),
            ::std::boxed::Box::pin($f1),
            ::std::boxed::Box::pin($f2),
            ::std::boxed::Box::pin($f3),
            ::std::boxed::Box::pin($f4),
        );
        let mut __o0 = ::core::option::Option::None;
        let mut __o1 = ::core::option::Option::None;
        let mut __o2 = ::core::option::Option::None;
        let mut __o3 = ::core::option::Option::None;
        let mut __o4 = ::core::option::Option::None;
        ::core::future::poll_fn(|__cx| {
            if __o0.is_none() {
                if let ::core::task::Poll::Ready(__v) =
                    ::core::future::Future::poll(::core::pin::Pin::as_mut(&mut __futs.0), __cx)
                {
                    __o0 = ::core::option::Option::Some(__v);
                }
            }
            if __o1.is_none() {
                if let ::core::task::Poll::Ready(__v) =
                    ::core::future::Future::poll(::core::pin::Pin::as_mut(&mut __futs.1), __cx)
                {
                    __o1 = ::core::option::Option::Some(__v);
                }
            }
            if __o2.is_none() {
                if let ::core::task::Poll::Ready(__v) =
                    ::core::future::Future::poll(::core::pin::Pin::as_mut(&mut __futs.2), __cx)
                {
                    __o2 = ::core::option::Option::Some(__v);
                }
            }
            if __o3.is_none() {
                if let ::core::task::Poll::Ready(__v) =
                    ::core::future::Future::poll(::core::pin::Pin::as_mut(&mut __futs.3), __cx)
                {
                    __o3 = ::core::option::Option::Some(__v);
                }
            }
            if __o4.is_none() {
                if let ::core::task::Poll::Ready(__v) =
                    ::core::future::Future::poll(::core::pin::Pin::as_mut(&mut __futs.4), __cx)
                {
                    __o4 = ::core::option::Option::Some(__v);
                }
            }
            if __o0.is_some()
                && __o1.is_some()
                && __o2.is_some()
                && __o3.is_some()
                && __o4.is_some()
            {
                ::core::task::Poll::Ready((
                    __o0.take().expect("sim_join slot"),
                    __o1.take().expect("sim_join slot"),
                    __o2.take().expect("sim_join slot"),
                    __o3.take().expect("sim_join slot"),
                    __o4.take().expect("sim_join slot"),
                ))
            } else {
                ::core::task::Poll::Pending
            }
        })
        .await
    }};
    ($f0:expr_2021, $f1:expr_2021, $f2:expr_2021, $f3:expr_2021, $f4:expr_2021, $f5:expr_2021 $(,)?) => {{
        let mut __futs = (
            ::std::boxed::Box::pin($f0),
            ::std::boxed::Box::pin($f1),
            ::std::boxed::Box::pin($f2),
            ::std::boxed::Box::pin($f3),
            ::std::boxed::Box::pin($f4),
            ::std::boxed::Box::pin($f5),
        );
        let mut __o0 = ::core::option::Option::None;
        let mut __o1 = ::core::option::Option::None;
        let mut __o2 = ::core::option::Option::None;
        let mut __o3 = ::core::option::Option::None;
        let mut __o4 = ::core::option::Option::None;
        let mut __o5 = ::core::option::Option::None;
        ::core::future::poll_fn(|__cx| {
            if __o0.is_none() {
                if let ::core::task::Poll::Ready(__v) =
                    ::core::future::Future::poll(::core::pin::Pin::as_mut(&mut __futs.0), __cx)
                {
                    __o0 = ::core::option::Option::Some(__v);
                }
            }
            if __o1.is_none() {
                if let ::core::task::Poll::Ready(__v) =
                    ::core::future::Future::poll(::core::pin::Pin::as_mut(&mut __futs.1), __cx)
                {
                    __o1 = ::core::option::Option::Some(__v);
                }
            }
            if __o2.is_none() {
                if let ::core::task::Poll::Ready(__v) =
                    ::core::future::Future::poll(::core::pin::Pin::as_mut(&mut __futs.2), __cx)
                {
                    __o2 = ::core::option::Option::Some(__v);
                }
            }
            if __o3.is_none() {
                if let ::core::task::Poll::Ready(__v) =
                    ::core::future::Future::poll(::core::pin::Pin::as_mut(&mut __futs.3), __cx)
                {
                    __o3 = ::core::option::Option::Some(__v);
                }
            }
            if __o4.is_none() {
                if let ::core::task::Poll::Ready(__v) =
                    ::core::future::Future::poll(::core::pin::Pin::as_mut(&mut __futs.4), __cx)
                {
                    __o4 = ::core::option::Option::Some(__v);
                }
            }
            if __o5.is_none() {
                if let ::core::task::Poll::Ready(__v) =
                    ::core::future::Future::poll(::core::pin::Pin::as_mut(&mut __futs.5), __cx)
                {
                    __o5 = ::core::option::Option::Some(__v);
                }
            }
            if __o0.is_some()
                && __o1.is_some()
                && __o2.is_some()
                && __o3.is_some()
                && __o4.is_some()
                && __o5.is_some()
            {
                ::core::task::Poll::Ready((
                    __o0.take().expect("sim_join slot"),
                    __o1.take().expect("sim_join slot"),
                    __o2.take().expect("sim_join slot"),
                    __o3.take().expect("sim_join slot"),
                    __o4.take().expect("sim_join slot"),
                    __o5.take().expect("sim_join slot"),
                ))
            } else {
                ::core::task::Poll::Pending
            }
        })
        .await
    }};
    ($f0:expr_2021, $f1:expr_2021, $f2:expr_2021, $f3:expr_2021, $f4:expr_2021, $f5:expr_2021, $f6:expr_2021 $(,)?) => {{
        let mut __futs = (
            ::std::boxed::Box::pin($f0),
            ::std::boxed::Box::pin($f1),
            ::std::boxed::Box::pin($f2),
            ::std::boxed::Box::pin($f3),
            ::std::boxed::Box::pin($f4),
            ::std::boxed::Box::pin($f5),
            ::std::boxed::Box::pin($f6),
        );
        let mut __o0 = ::core::option::Option::None;
        let mut __o1 = ::core::option::Option::None;
        let mut __o2 = ::core::option::Option::None;
        let mut __o3 = ::core::option::Option::None;
        let mut __o4 = ::core::option::Option::None;
        let mut __o5 = ::core::option::Option::None;
        let mut __o6 = ::core::option::Option::None;
        ::core::future::poll_fn(|__cx| {
            if __o0.is_none() {
                if let ::core::task::Poll::Ready(__v) =
                    ::core::future::Future::poll(::core::pin::Pin::as_mut(&mut __futs.0), __cx)
                {
                    __o0 = ::core::option::Option::Some(__v);
                }
            }
            if __o1.is_none() {
                if let ::core::task::Poll::Ready(__v) =
                    ::core::future::Future::poll(::core::pin::Pin::as_mut(&mut __futs.1), __cx)
                {
                    __o1 = ::core::option::Option::Some(__v);
                }
            }
            if __o2.is_none() {
                if let ::core::task::Poll::Ready(__v) =
                    ::core::future::Future::poll(::core::pin::Pin::as_mut(&mut __futs.2), __cx)
                {
                    __o2 = ::core::option::Option::Some(__v);
                }
            }
            if __o3.is_none() {
                if let ::core::task::Poll::Ready(__v) =
                    ::core::future::Future::poll(::core::pin::Pin::as_mut(&mut __futs.3), __cx)
                {
                    __o3 = ::core::option::Option::Some(__v);
                }
            }
            if __o4.is_none() {
                if let ::core::task::Poll::Ready(__v) =
                    ::core::future::Future::poll(::core::pin::Pin::as_mut(&mut __futs.4), __cx)
                {
                    __o4 = ::core::option::Option::Some(__v);
                }
            }
            if __o5.is_none() {
                if let ::core::task::Poll::Ready(__v) =
                    ::core::future::Future::poll(::core::pin::Pin::as_mut(&mut __futs.5), __cx)
                {
                    __o5 = ::core::option::Option::Some(__v);
                }
            }
            if __o6.is_none() {
                if let ::core::task::Poll::Ready(__v) =
                    ::core::future::Future::poll(::core::pin::Pin::as_mut(&mut __futs.6), __cx)
                {
                    __o6 = ::core::option::Option::Some(__v);
                }
            }
            if __o0.is_some()
                && __o1.is_some()
                && __o2.is_some()
                && __o3.is_some()
                && __o4.is_some()
                && __o5.is_some()
                && __o6.is_some()
            {
                ::core::task::Poll::Ready((
                    __o0.take().expect("sim_join slot"),
                    __o1.take().expect("sim_join slot"),
                    __o2.take().expect("sim_join slot"),
                    __o3.take().expect("sim_join slot"),
                    __o4.take().expect("sim_join slot"),
                    __o5.take().expect("sim_join slot"),
                    __o6.take().expect("sim_join slot"),
                ))
            } else {
                ::core::task::Poll::Pending
            }
        })
        .await
    }};
    ($f0:expr_2021, $f1:expr_2021, $f2:expr_2021, $f3:expr_2021, $f4:expr_2021, $f5:expr_2021, $f6:expr_2021, $f7:expr_2021 $(,)?) => {{
        let mut __futs = (
            ::std::boxed::Box::pin($f0),
            ::std::boxed::Box::pin($f1),
            ::std::boxed::Box::pin($f2),
            ::std::boxed::Box::pin($f3),
            ::std::boxed::Box::pin($f4),
            ::std::boxed::Box::pin($f5),
            ::std::boxed::Box::pin($f6),
            ::std::boxed::Box::pin($f7),
        );
        let mut __o0 = ::core::option::Option::None;
        let mut __o1 = ::core::option::Option::None;
        let mut __o2 = ::core::option::Option::None;
        let mut __o3 = ::core::option::Option::None;
        let mut __o4 = ::core::option::Option::None;
        let mut __o5 = ::core::option::Option::None;
        let mut __o6 = ::core::option::Option::None;
        let mut __o7 = ::core::option::Option::None;
        ::core::future::poll_fn(|__cx| {
            if __o0.is_none() {
                if let ::core::task::Poll::Ready(__v) =
                    ::core::future::Future::poll(::core::pin::Pin::as_mut(&mut __futs.0), __cx)
                {
                    __o0 = ::core::option::Option::Some(__v);
                }
            }
            if __o1.is_none() {
                if let ::core::task::Poll::Ready(__v) =
                    ::core::future::Future::poll(::core::pin::Pin::as_mut(&mut __futs.1), __cx)
                {
                    __o1 = ::core::option::Option::Some(__v);
                }
            }
            if __o2.is_none() {
                if let ::core::task::Poll::Ready(__v) =
                    ::core::future::Future::poll(::core::pin::Pin::as_mut(&mut __futs.2), __cx)
                {
                    __o2 = ::core::option::Option::Some(__v);
                }
            }
            if __o3.is_none() {
                if let ::core::task::Poll::Ready(__v) =
                    ::core::future::Future::poll(::core::pin::Pin::as_mut(&mut __futs.3), __cx)
                {
                    __o3 = ::core::option::Option::Some(__v);
                }
            }
            if __o4.is_none() {
                if let ::core::task::Poll::Ready(__v) =
                    ::core::future::Future::poll(::core::pin::Pin::as_mut(&mut __futs.4), __cx)
                {
                    __o4 = ::core::option::Option::Some(__v);
                }
            }
            if __o5.is_none() {
                if let ::core::task::Poll::Ready(__v) =
                    ::core::future::Future::poll(::core::pin::Pin::as_mut(&mut __futs.5), __cx)
                {
                    __o5 = ::core::option::Option::Some(__v);
                }
            }
            if __o6.is_none() {
                if let ::core::task::Poll::Ready(__v) =
                    ::core::future::Future::poll(::core::pin::Pin::as_mut(&mut __futs.6), __cx)
                {
                    __o6 = ::core::option::Option::Some(__v);
                }
            }
            if __o7.is_none() {
                if let ::core::task::Poll::Ready(__v) =
                    ::core::future::Future::poll(::core::pin::Pin::as_mut(&mut __futs.7), __cx)
                {
                    __o7 = ::core::option::Option::Some(__v);
                }
            }
            if __o0.is_some()
                && __o1.is_some()
                && __o2.is_some()
                && __o3.is_some()
                && __o4.is_some()
                && __o5.is_some()
                && __o6.is_some()
                && __o7.is_some()
            {
                ::core::task::Poll::Ready((
                    __o0.take().expect("sim_join slot"),
                    __o1.take().expect("sim_join slot"),
                    __o2.take().expect("sim_join slot"),
                    __o3.take().expect("sim_join slot"),
                    __o4.take().expect("sim_join slot"),
                    __o5.take().expect("sim_join slot"),
                    __o6.take().expect("sim_join slot"),
                    __o7.take().expect("sim_join slot"),
                ))
            } else {
                ::core::task::Poll::Pending
            }
        })
        .await
    }};
}

#[macro_export]
macro_rules! sim_join {
    ($f0:expr_2021 $(,)?) => {
        $crate::__sim_join_n!($f0)
    };
    ($f0:expr_2021, $f1:expr_2021 $(,)?) => {
        $crate::__sim_join_n!($f0, $f1)
    };
    ($f0:expr_2021, $f1:expr_2021, $f2:expr_2021 $(,)?) => {
        $crate::__sim_join_n!($f0, $f1, $f2)
    };
    ($f0:expr_2021, $f1:expr_2021, $f2:expr_2021, $f3:expr_2021 $(,)?) => {
        $crate::__sim_join_n!($f0, $f1, $f2, $f3)
    };
    ($f0:expr_2021, $f1:expr_2021, $f2:expr_2021, $f3:expr_2021, $f4:expr_2021 $(,)?) => {
        $crate::__sim_join_n!($f0, $f1, $f2, $f3, $f4)
    };
    ($f0:expr_2021, $f1:expr_2021, $f2:expr_2021, $f3:expr_2021, $f4:expr_2021, $f5:expr_2021 $(,)?) => {
        $crate::__sim_join_n!($f0, $f1, $f2, $f3, $f4, $f5)
    };
    ($f0:expr_2021, $f1:expr_2021, $f2:expr_2021, $f3:expr_2021, $f4:expr_2021, $f5:expr_2021, $f6:expr_2021 $(,)?) => {
        $crate::__sim_join_n!($f0, $f1, $f2, $f3, $f4, $f5, $f6)
    };
    ($f0:expr_2021, $f1:expr_2021, $f2:expr_2021, $f3:expr_2021, $f4:expr_2021, $f5:expr_2021, $f6:expr_2021, $f7:expr_2021 $(,)?) => {
        $crate::__sim_join_n!($f0, $f1, $f2, $f3, $f4, $f5, $f6, $f7)
    };
}

#[macro_export]
#[doc(hidden)]
macro_rules! __sim_select_start {
    (biased, $round:expr_2021, $n:expr_2021) => {{
        let _ = ($round, $n);
        0usize
    }};
    (fair, $round:expr_2021, $n:expr_2021) => {{
        $crate::macros::__macro_support::splitmix64_select_offset(
            $crate::macros::__macro_support::current_select_seed(),
            $round,
            $n,
        )
    }};
}

#[macro_export]
#[doc(hidden)]
macro_rules! __sim_select_n {
    ($mode:ident; { $p0:pat = $f0:expr_2021, if $g0:expr_2021 => $b0:expr_2021 }) => {{
        #[allow(dead_code)]
        enum __Out<T0> {
            Arm0(T0),
        }
        let __picked = {
            // Exactly one arm: the selected index is always 0, so no modulo
            // or round offset is needed.
            let mut __fut = ::std::boxed::Box::pin($f0);
            let mut __disabled = false;
            ::core::future::poll_fn(|__cx| {
                let mut __any = false;
                if !__disabled {
                    let __guard: bool = $g0;
                    if __guard {
                        __any = true;
                        match ::core::future::Future::poll(
                            ::core::pin::Pin::as_mut(&mut __fut),
                            __cx,
                        ) {
                            ::core::task::Poll::Ready(__val) => {
                                #[allow(unused_variables, unreachable_patterns)]
                                let __matched = match &__val {
                                    $p0 => true,
                                    _ => false,
                                };
                                if __matched {
                                    return ::core::task::Poll::Ready(__Out::Arm0(__val));
                                }
                                __disabled = true;
                            }
                            ::core::task::Poll::Pending => {}
                        }
                    }
                }
                if !__any || __disabled {
                    ::core::panic!("xqua-rs sim_select! all branches disabled");
                }
                ::core::task::Poll::Pending
            })
            .await
        };
        match __picked {
            __Out::Arm0(__v) =>
            {
                #[allow(unreachable_patterns)]
                match __v {
                    $p0 => $b0,
                    _ => ::core::panic!("xqua-rs sim_select! all branches disabled"),
                }
            }
        }
    }};
    ($mode:ident; { $p0:pat = $f0:expr_2021, if $g0:expr_2021 => $b0:expr_2021 } { $p1:pat = $f1:expr_2021, if $g1:expr_2021 => $b1:expr_2021 }) => {{
        #[allow(dead_code)]
        enum __Out<T0, T1> {
            Arm0(T0),
            Arm1(T1),
        }
        let __picked = {
            let mut __futs = (::std::boxed::Box::pin($f0), ::std::boxed::Box::pin($f1));
            let mut __disabled = [false; 2];
            let mut __round: u64 = 0;
            ::core::future::poll_fn(|__cx| {
                let __r = __round;
                __round = __round.wrapping_add(1);
                let __start = $crate::__sim_select_start!($mode, __r, 2);
                let mut __any = false;
                let mut __step = 0usize;
                while __step < 2 {
                    let __idx = (__start + __step) % 2;
                    __step += 1;
                    if __idx == 0 && !__disabled[0] {
                        let __guard: bool = $g0;
                        if __guard {
                            __any = true;
                            match ::core::future::Future::poll(
                                ::core::pin::Pin::as_mut(&mut __futs.0),
                                __cx,
                            ) {
                                ::core::task::Poll::Ready(__val) => {
                                    #[allow(unused_variables, unreachable_patterns)]
                                    let __matched = match &__val {
                                        $p0 => true,
                                        _ => false,
                                    };
                                    if __matched {
                                        return ::core::task::Poll::Ready(__Out::Arm0(__val));
                                    }
                                    __disabled[0] = true;
                                }
                                ::core::task::Poll::Pending => {}
                            }
                        }
                    }
                    if __idx == 1 && !__disabled[1] {
                        let __guard: bool = $g1;
                        if __guard {
                            __any = true;
                            match ::core::future::Future::poll(
                                ::core::pin::Pin::as_mut(&mut __futs.1),
                                __cx,
                            ) {
                                ::core::task::Poll::Ready(__val) => {
                                    #[allow(unused_variables, unreachable_patterns)]
                                    let __matched = match &__val {
                                        $p1 => true,
                                        _ => false,
                                    };
                                    if __matched {
                                        return ::core::task::Poll::Ready(__Out::Arm1(__val));
                                    }
                                    __disabled[1] = true;
                                }
                                ::core::task::Poll::Pending => {}
                            }
                        }
                    }
                }
                if !__any || __disabled.iter().all(|__d| *__d) {
                    ::core::panic!("xqua-rs sim_select! all branches disabled");
                }
                ::core::task::Poll::Pending
            })
            .await
        };
        match __picked {
            __Out::Arm0(__v) =>
            {
                #[allow(unreachable_patterns)]
                match __v {
                    $p0 => $b0,
                    _ => ::core::panic!("xqua-rs sim_select! all branches disabled"),
                }
            }
            __Out::Arm1(__v) =>
            {
                #[allow(unreachable_patterns)]
                match __v {
                    $p1 => $b1,
                    _ => ::core::panic!("xqua-rs sim_select! all branches disabled"),
                }
            }
        }
    }};
    ($mode:ident; { $p0:pat = $f0:expr_2021, if $g0:expr_2021 => $b0:expr_2021 } { $p1:pat = $f1:expr_2021, if $g1:expr_2021 => $b1:expr_2021 } { $p2:pat = $f2:expr_2021, if $g2:expr_2021 => $b2:expr_2021 }) => {{
        #[allow(dead_code)]
        enum __Out<T0, T1, T2> {
            Arm0(T0),
            Arm1(T1),
            Arm2(T2),
        }
        let __picked = {
            let mut __futs = (
                ::std::boxed::Box::pin($f0),
                ::std::boxed::Box::pin($f1),
                ::std::boxed::Box::pin($f2),
            );
            let mut __disabled = [false; 3];
            let mut __round: u64 = 0;
            ::core::future::poll_fn(|__cx| {
                let __r = __round;
                __round = __round.wrapping_add(1);
                let __start = $crate::__sim_select_start!($mode, __r, 3);
                let mut __any = false;
                let mut __step = 0usize;
                while __step < 3 {
                    let __idx = (__start + __step) % 3;
                    __step += 1;
                    if __idx == 0 && !__disabled[0] {
                        let __guard: bool = $g0;
                        if __guard {
                            __any = true;
                            match ::core::future::Future::poll(
                                ::core::pin::Pin::as_mut(&mut __futs.0),
                                __cx,
                            ) {
                                ::core::task::Poll::Ready(__val) => {
                                    #[allow(unused_variables, unreachable_patterns)]
                                    let __matched = match &__val {
                                        $p0 => true,
                                        _ => false,
                                    };
                                    if __matched {
                                        return ::core::task::Poll::Ready(__Out::Arm0(__val));
                                    }
                                    __disabled[0] = true;
                                }
                                ::core::task::Poll::Pending => {}
                            }
                        }
                    }
                    if __idx == 1 && !__disabled[1] {
                        let __guard: bool = $g1;
                        if __guard {
                            __any = true;
                            match ::core::future::Future::poll(
                                ::core::pin::Pin::as_mut(&mut __futs.1),
                                __cx,
                            ) {
                                ::core::task::Poll::Ready(__val) => {
                                    #[allow(unused_variables, unreachable_patterns)]
                                    let __matched = match &__val {
                                        $p1 => true,
                                        _ => false,
                                    };
                                    if __matched {
                                        return ::core::task::Poll::Ready(__Out::Arm1(__val));
                                    }
                                    __disabled[1] = true;
                                }
                                ::core::task::Poll::Pending => {}
                            }
                        }
                    }
                    if __idx == 2 && !__disabled[2] {
                        let __guard: bool = $g2;
                        if __guard {
                            __any = true;
                            match ::core::future::Future::poll(
                                ::core::pin::Pin::as_mut(&mut __futs.2),
                                __cx,
                            ) {
                                ::core::task::Poll::Ready(__val) => {
                                    #[allow(unused_variables, unreachable_patterns)]
                                    let __matched = match &__val {
                                        $p2 => true,
                                        _ => false,
                                    };
                                    if __matched {
                                        return ::core::task::Poll::Ready(__Out::Arm2(__val));
                                    }
                                    __disabled[2] = true;
                                }
                                ::core::task::Poll::Pending => {}
                            }
                        }
                    }
                }
                if !__any || __disabled.iter().all(|__d| *__d) {
                    ::core::panic!("xqua-rs sim_select! all branches disabled");
                }
                ::core::task::Poll::Pending
            })
            .await
        };
        match __picked {
            __Out::Arm0(__v) =>
            {
                #[allow(unreachable_patterns)]
                match __v {
                    $p0 => $b0,
                    _ => ::core::panic!("xqua-rs sim_select! all branches disabled"),
                }
            }
            __Out::Arm1(__v) =>
            {
                #[allow(unreachable_patterns)]
                match __v {
                    $p1 => $b1,
                    _ => ::core::panic!("xqua-rs sim_select! all branches disabled"),
                }
            }
            __Out::Arm2(__v) =>
            {
                #[allow(unreachable_patterns)]
                match __v {
                    $p2 => $b2,
                    _ => ::core::panic!("xqua-rs sim_select! all branches disabled"),
                }
            }
        }
    }};
    ($mode:ident; { $p0:pat = $f0:expr_2021, if $g0:expr_2021 => $b0:expr_2021 } { $p1:pat = $f1:expr_2021, if $g1:expr_2021 => $b1:expr_2021 } { $p2:pat = $f2:expr_2021, if $g2:expr_2021 => $b2:expr_2021 } { $p3:pat = $f3:expr_2021, if $g3:expr_2021 => $b3:expr_2021 }) => {{
        #[allow(dead_code)]
        enum __Out<T0, T1, T2, T3> {
            Arm0(T0),
            Arm1(T1),
            Arm2(T2),
            Arm3(T3),
        }
        let __picked = {
            let mut __futs = (
                ::std::boxed::Box::pin($f0),
                ::std::boxed::Box::pin($f1),
                ::std::boxed::Box::pin($f2),
                ::std::boxed::Box::pin($f3),
            );
            let mut __disabled = [false; 4];
            let mut __round: u64 = 0;
            ::core::future::poll_fn(|__cx| {
                let __r = __round;
                __round = __round.wrapping_add(1);
                let __start = $crate::__sim_select_start!($mode, __r, 4);
                let mut __any = false;
                let mut __step = 0usize;
                while __step < 4 {
                    let __idx = (__start + __step) % 4;
                    __step += 1;
                    if __idx == 0 && !__disabled[0] {
                        let __guard: bool = $g0;
                        if __guard {
                            __any = true;
                            match ::core::future::Future::poll(
                                ::core::pin::Pin::as_mut(&mut __futs.0),
                                __cx,
                            ) {
                                ::core::task::Poll::Ready(__val) => {
                                    #[allow(unused_variables, unreachable_patterns)]
                                    let __matched = match &__val {
                                        $p0 => true,
                                        _ => false,
                                    };
                                    if __matched {
                                        return ::core::task::Poll::Ready(__Out::Arm0(__val));
                                    }
                                    __disabled[0] = true;
                                }
                                ::core::task::Poll::Pending => {}
                            }
                        }
                    }
                    if __idx == 1 && !__disabled[1] {
                        let __guard: bool = $g1;
                        if __guard {
                            __any = true;
                            match ::core::future::Future::poll(
                                ::core::pin::Pin::as_mut(&mut __futs.1),
                                __cx,
                            ) {
                                ::core::task::Poll::Ready(__val) => {
                                    #[allow(unused_variables, unreachable_patterns)]
                                    let __matched = match &__val {
                                        $p1 => true,
                                        _ => false,
                                    };
                                    if __matched {
                                        return ::core::task::Poll::Ready(__Out::Arm1(__val));
                                    }
                                    __disabled[1] = true;
                                }
                                ::core::task::Poll::Pending => {}
                            }
                        }
                    }
                    if __idx == 2 && !__disabled[2] {
                        let __guard: bool = $g2;
                        if __guard {
                            __any = true;
                            match ::core::future::Future::poll(
                                ::core::pin::Pin::as_mut(&mut __futs.2),
                                __cx,
                            ) {
                                ::core::task::Poll::Ready(__val) => {
                                    #[allow(unused_variables, unreachable_patterns)]
                                    let __matched = match &__val {
                                        $p2 => true,
                                        _ => false,
                                    };
                                    if __matched {
                                        return ::core::task::Poll::Ready(__Out::Arm2(__val));
                                    }
                                    __disabled[2] = true;
                                }
                                ::core::task::Poll::Pending => {}
                            }
                        }
                    }
                    if __idx == 3 && !__disabled[3] {
                        let __guard: bool = $g3;
                        if __guard {
                            __any = true;
                            match ::core::future::Future::poll(
                                ::core::pin::Pin::as_mut(&mut __futs.3),
                                __cx,
                            ) {
                                ::core::task::Poll::Ready(__val) => {
                                    #[allow(unused_variables, unreachable_patterns)]
                                    let __matched = match &__val {
                                        $p3 => true,
                                        _ => false,
                                    };
                                    if __matched {
                                        return ::core::task::Poll::Ready(__Out::Arm3(__val));
                                    }
                                    __disabled[3] = true;
                                }
                                ::core::task::Poll::Pending => {}
                            }
                        }
                    }
                }
                if !__any || __disabled.iter().all(|__d| *__d) {
                    ::core::panic!("xqua-rs sim_select! all branches disabled");
                }
                ::core::task::Poll::Pending
            })
            .await
        };
        match __picked {
            __Out::Arm0(__v) =>
            {
                #[allow(unreachable_patterns)]
                match __v {
                    $p0 => $b0,
                    _ => ::core::panic!("xqua-rs sim_select! all branches disabled"),
                }
            }
            __Out::Arm1(__v) =>
            {
                #[allow(unreachable_patterns)]
                match __v {
                    $p1 => $b1,
                    _ => ::core::panic!("xqua-rs sim_select! all branches disabled"),
                }
            }
            __Out::Arm2(__v) =>
            {
                #[allow(unreachable_patterns)]
                match __v {
                    $p2 => $b2,
                    _ => ::core::panic!("xqua-rs sim_select! all branches disabled"),
                }
            }
            __Out::Arm3(__v) =>
            {
                #[allow(unreachable_patterns)]
                match __v {
                    $p3 => $b3,
                    _ => ::core::panic!("xqua-rs sim_select! all branches disabled"),
                }
            }
        }
    }};
    ($mode:ident; { $p0:pat = $f0:expr_2021, if $g0:expr_2021 => $b0:expr_2021 } { $p1:pat = $f1:expr_2021, if $g1:expr_2021 => $b1:expr_2021 } { $p2:pat = $f2:expr_2021, if $g2:expr_2021 => $b2:expr_2021 } { $p3:pat = $f3:expr_2021, if $g3:expr_2021 => $b3:expr_2021 } { $p4:pat = $f4:expr_2021, if $g4:expr_2021 => $b4:expr_2021 }) => {{
        #[allow(dead_code)]
        enum __Out<T0, T1, T2, T3, T4> {
            Arm0(T0),
            Arm1(T1),
            Arm2(T2),
            Arm3(T3),
            Arm4(T4),
        }
        let __picked = {
            let mut __futs = (
                ::std::boxed::Box::pin($f0),
                ::std::boxed::Box::pin($f1),
                ::std::boxed::Box::pin($f2),
                ::std::boxed::Box::pin($f3),
                ::std::boxed::Box::pin($f4),
            );
            let mut __disabled = [false; 5];
            let mut __round: u64 = 0;
            ::core::future::poll_fn(|__cx| {
                let __r = __round;
                __round = __round.wrapping_add(1);
                let __start = $crate::__sim_select_start!($mode, __r, 5);
                let mut __any = false;
                let mut __step = 0usize;
                while __step < 5 {
                    let __idx = (__start + __step) % 5;
                    __step += 1;
                    if __idx == 0 && !__disabled[0] {
                        let __guard: bool = $g0;
                        if __guard {
                            __any = true;
                            match ::core::future::Future::poll(
                                ::core::pin::Pin::as_mut(&mut __futs.0),
                                __cx,
                            ) {
                                ::core::task::Poll::Ready(__val) => {
                                    #[allow(unused_variables, unreachable_patterns)]
                                    let __matched = match &__val {
                                        $p0 => true,
                                        _ => false,
                                    };
                                    if __matched {
                                        return ::core::task::Poll::Ready(__Out::Arm0(__val));
                                    }
                                    __disabled[0] = true;
                                }
                                ::core::task::Poll::Pending => {}
                            }
                        }
                    }
                    if __idx == 1 && !__disabled[1] {
                        let __guard: bool = $g1;
                        if __guard {
                            __any = true;
                            match ::core::future::Future::poll(
                                ::core::pin::Pin::as_mut(&mut __futs.1),
                                __cx,
                            ) {
                                ::core::task::Poll::Ready(__val) => {
                                    #[allow(unused_variables, unreachable_patterns)]
                                    let __matched = match &__val {
                                        $p1 => true,
                                        _ => false,
                                    };
                                    if __matched {
                                        return ::core::task::Poll::Ready(__Out::Arm1(__val));
                                    }
                                    __disabled[1] = true;
                                }
                                ::core::task::Poll::Pending => {}
                            }
                        }
                    }
                    if __idx == 2 && !__disabled[2] {
                        let __guard: bool = $g2;
                        if __guard {
                            __any = true;
                            match ::core::future::Future::poll(
                                ::core::pin::Pin::as_mut(&mut __futs.2),
                                __cx,
                            ) {
                                ::core::task::Poll::Ready(__val) => {
                                    #[allow(unused_variables, unreachable_patterns)]
                                    let __matched = match &__val {
                                        $p2 => true,
                                        _ => false,
                                    };
                                    if __matched {
                                        return ::core::task::Poll::Ready(__Out::Arm2(__val));
                                    }
                                    __disabled[2] = true;
                                }
                                ::core::task::Poll::Pending => {}
                            }
                        }
                    }
                    if __idx == 3 && !__disabled[3] {
                        let __guard: bool = $g3;
                        if __guard {
                            __any = true;
                            match ::core::future::Future::poll(
                                ::core::pin::Pin::as_mut(&mut __futs.3),
                                __cx,
                            ) {
                                ::core::task::Poll::Ready(__val) => {
                                    #[allow(unused_variables, unreachable_patterns)]
                                    let __matched = match &__val {
                                        $p3 => true,
                                        _ => false,
                                    };
                                    if __matched {
                                        return ::core::task::Poll::Ready(__Out::Arm3(__val));
                                    }
                                    __disabled[3] = true;
                                }
                                ::core::task::Poll::Pending => {}
                            }
                        }
                    }
                    if __idx == 4 && !__disabled[4] {
                        let __guard: bool = $g4;
                        if __guard {
                            __any = true;
                            match ::core::future::Future::poll(
                                ::core::pin::Pin::as_mut(&mut __futs.4),
                                __cx,
                            ) {
                                ::core::task::Poll::Ready(__val) => {
                                    #[allow(unused_variables, unreachable_patterns)]
                                    let __matched = match &__val {
                                        $p4 => true,
                                        _ => false,
                                    };
                                    if __matched {
                                        return ::core::task::Poll::Ready(__Out::Arm4(__val));
                                    }
                                    __disabled[4] = true;
                                }
                                ::core::task::Poll::Pending => {}
                            }
                        }
                    }
                }
                if !__any || __disabled.iter().all(|__d| *__d) {
                    ::core::panic!("xqua-rs sim_select! all branches disabled");
                }
                ::core::task::Poll::Pending
            })
            .await
        };
        match __picked {
            __Out::Arm0(__v) =>
            {
                #[allow(unreachable_patterns)]
                match __v {
                    $p0 => $b0,
                    _ => ::core::panic!("xqua-rs sim_select! all branches disabled"),
                }
            }
            __Out::Arm1(__v) =>
            {
                #[allow(unreachable_patterns)]
                match __v {
                    $p1 => $b1,
                    _ => ::core::panic!("xqua-rs sim_select! all branches disabled"),
                }
            }
            __Out::Arm2(__v) =>
            {
                #[allow(unreachable_patterns)]
                match __v {
                    $p2 => $b2,
                    _ => ::core::panic!("xqua-rs sim_select! all branches disabled"),
                }
            }
            __Out::Arm3(__v) =>
            {
                #[allow(unreachable_patterns)]
                match __v {
                    $p3 => $b3,
                    _ => ::core::panic!("xqua-rs sim_select! all branches disabled"),
                }
            }
            __Out::Arm4(__v) =>
            {
                #[allow(unreachable_patterns)]
                match __v {
                    $p4 => $b4,
                    _ => ::core::panic!("xqua-rs sim_select! all branches disabled"),
                }
            }
        }
    }};
    ($mode:ident; { $p0:pat = $f0:expr_2021, if $g0:expr_2021 => $b0:expr_2021 } { $p1:pat = $f1:expr_2021, if $g1:expr_2021 => $b1:expr_2021 } { $p2:pat = $f2:expr_2021, if $g2:expr_2021 => $b2:expr_2021 } { $p3:pat = $f3:expr_2021, if $g3:expr_2021 => $b3:expr_2021 } { $p4:pat = $f4:expr_2021, if $g4:expr_2021 => $b4:expr_2021 } { $p5:pat = $f5:expr_2021, if $g5:expr_2021 => $b5:expr_2021 }) => {{
        #[allow(dead_code)]
        enum __Out<T0, T1, T2, T3, T4, T5> {
            Arm0(T0),
            Arm1(T1),
            Arm2(T2),
            Arm3(T3),
            Arm4(T4),
            Arm5(T5),
        }
        let __picked = {
            let mut __futs = (
                ::std::boxed::Box::pin($f0),
                ::std::boxed::Box::pin($f1),
                ::std::boxed::Box::pin($f2),
                ::std::boxed::Box::pin($f3),
                ::std::boxed::Box::pin($f4),
                ::std::boxed::Box::pin($f5),
            );
            let mut __disabled = [false; 6];
            let mut __round: u64 = 0;
            ::core::future::poll_fn(|__cx| {
                let __r = __round;
                __round = __round.wrapping_add(1);
                let __start = $crate::__sim_select_start!($mode, __r, 6);
                let mut __any = false;
                let mut __step = 0usize;
                while __step < 6 {
                    let __idx = (__start + __step) % 6;
                    __step += 1;
                    if __idx == 0 && !__disabled[0] {
                        let __guard: bool = $g0;
                        if __guard {
                            __any = true;
                            match ::core::future::Future::poll(
                                ::core::pin::Pin::as_mut(&mut __futs.0),
                                __cx,
                            ) {
                                ::core::task::Poll::Ready(__val) => {
                                    #[allow(unused_variables, unreachable_patterns)]
                                    let __matched = match &__val {
                                        $p0 => true,
                                        _ => false,
                                    };
                                    if __matched {
                                        return ::core::task::Poll::Ready(__Out::Arm0(__val));
                                    }
                                    __disabled[0] = true;
                                }
                                ::core::task::Poll::Pending => {}
                            }
                        }
                    }
                    if __idx == 1 && !__disabled[1] {
                        let __guard: bool = $g1;
                        if __guard {
                            __any = true;
                            match ::core::future::Future::poll(
                                ::core::pin::Pin::as_mut(&mut __futs.1),
                                __cx,
                            ) {
                                ::core::task::Poll::Ready(__val) => {
                                    #[allow(unused_variables, unreachable_patterns)]
                                    let __matched = match &__val {
                                        $p1 => true,
                                        _ => false,
                                    };
                                    if __matched {
                                        return ::core::task::Poll::Ready(__Out::Arm1(__val));
                                    }
                                    __disabled[1] = true;
                                }
                                ::core::task::Poll::Pending => {}
                            }
                        }
                    }
                    if __idx == 2 && !__disabled[2] {
                        let __guard: bool = $g2;
                        if __guard {
                            __any = true;
                            match ::core::future::Future::poll(
                                ::core::pin::Pin::as_mut(&mut __futs.2),
                                __cx,
                            ) {
                                ::core::task::Poll::Ready(__val) => {
                                    #[allow(unused_variables, unreachable_patterns)]
                                    let __matched = match &__val {
                                        $p2 => true,
                                        _ => false,
                                    };
                                    if __matched {
                                        return ::core::task::Poll::Ready(__Out::Arm2(__val));
                                    }
                                    __disabled[2] = true;
                                }
                                ::core::task::Poll::Pending => {}
                            }
                        }
                    }
                    if __idx == 3 && !__disabled[3] {
                        let __guard: bool = $g3;
                        if __guard {
                            __any = true;
                            match ::core::future::Future::poll(
                                ::core::pin::Pin::as_mut(&mut __futs.3),
                                __cx,
                            ) {
                                ::core::task::Poll::Ready(__val) => {
                                    #[allow(unused_variables, unreachable_patterns)]
                                    let __matched = match &__val {
                                        $p3 => true,
                                        _ => false,
                                    };
                                    if __matched {
                                        return ::core::task::Poll::Ready(__Out::Arm3(__val));
                                    }
                                    __disabled[3] = true;
                                }
                                ::core::task::Poll::Pending => {}
                            }
                        }
                    }
                    if __idx == 4 && !__disabled[4] {
                        let __guard: bool = $g4;
                        if __guard {
                            __any = true;
                            match ::core::future::Future::poll(
                                ::core::pin::Pin::as_mut(&mut __futs.4),
                                __cx,
                            ) {
                                ::core::task::Poll::Ready(__val) => {
                                    #[allow(unused_variables, unreachable_patterns)]
                                    let __matched = match &__val {
                                        $p4 => true,
                                        _ => false,
                                    };
                                    if __matched {
                                        return ::core::task::Poll::Ready(__Out::Arm4(__val));
                                    }
                                    __disabled[4] = true;
                                }
                                ::core::task::Poll::Pending => {}
                            }
                        }
                    }
                    if __idx == 5 && !__disabled[5] {
                        let __guard: bool = $g5;
                        if __guard {
                            __any = true;
                            match ::core::future::Future::poll(
                                ::core::pin::Pin::as_mut(&mut __futs.5),
                                __cx,
                            ) {
                                ::core::task::Poll::Ready(__val) => {
                                    #[allow(unused_variables, unreachable_patterns)]
                                    let __matched = match &__val {
                                        $p5 => true,
                                        _ => false,
                                    };
                                    if __matched {
                                        return ::core::task::Poll::Ready(__Out::Arm5(__val));
                                    }
                                    __disabled[5] = true;
                                }
                                ::core::task::Poll::Pending => {}
                            }
                        }
                    }
                }
                if !__any || __disabled.iter().all(|__d| *__d) {
                    ::core::panic!("xqua-rs sim_select! all branches disabled");
                }
                ::core::task::Poll::Pending
            })
            .await
        };
        match __picked {
            __Out::Arm0(__v) =>
            {
                #[allow(unreachable_patterns)]
                match __v {
                    $p0 => $b0,
                    _ => ::core::panic!("xqua-rs sim_select! all branches disabled"),
                }
            }
            __Out::Arm1(__v) =>
            {
                #[allow(unreachable_patterns)]
                match __v {
                    $p1 => $b1,
                    _ => ::core::panic!("xqua-rs sim_select! all branches disabled"),
                }
            }
            __Out::Arm2(__v) =>
            {
                #[allow(unreachable_patterns)]
                match __v {
                    $p2 => $b2,
                    _ => ::core::panic!("xqua-rs sim_select! all branches disabled"),
                }
            }
            __Out::Arm3(__v) =>
            {
                #[allow(unreachable_patterns)]
                match __v {
                    $p3 => $b3,
                    _ => ::core::panic!("xqua-rs sim_select! all branches disabled"),
                }
            }
            __Out::Arm4(__v) =>
            {
                #[allow(unreachable_patterns)]
                match __v {
                    $p4 => $b4,
                    _ => ::core::panic!("xqua-rs sim_select! all branches disabled"),
                }
            }
            __Out::Arm5(__v) =>
            {
                #[allow(unreachable_patterns)]
                match __v {
                    $p5 => $b5,
                    _ => ::core::panic!("xqua-rs sim_select! all branches disabled"),
                }
            }
        }
    }};
    ($mode:ident; { $p0:pat = $f0:expr_2021, if $g0:expr_2021 => $b0:expr_2021 } { $p1:pat = $f1:expr_2021, if $g1:expr_2021 => $b1:expr_2021 } { $p2:pat = $f2:expr_2021, if $g2:expr_2021 => $b2:expr_2021 } { $p3:pat = $f3:expr_2021, if $g3:expr_2021 => $b3:expr_2021 } { $p4:pat = $f4:expr_2021, if $g4:expr_2021 => $b4:expr_2021 } { $p5:pat = $f5:expr_2021, if $g5:expr_2021 => $b5:expr_2021 } { $p6:pat = $f6:expr_2021, if $g6:expr_2021 => $b6:expr_2021 }) => {{
        #[allow(dead_code)]
        enum __Out<T0, T1, T2, T3, T4, T5, T6> {
            Arm0(T0),
            Arm1(T1),
            Arm2(T2),
            Arm3(T3),
            Arm4(T4),
            Arm5(T5),
            Arm6(T6),
        }
        let __picked = {
            let mut __futs = (
                ::std::boxed::Box::pin($f0),
                ::std::boxed::Box::pin($f1),
                ::std::boxed::Box::pin($f2),
                ::std::boxed::Box::pin($f3),
                ::std::boxed::Box::pin($f4),
                ::std::boxed::Box::pin($f5),
                ::std::boxed::Box::pin($f6),
            );
            let mut __disabled = [false; 7];
            let mut __round: u64 = 0;
            ::core::future::poll_fn(|__cx| {
                let __r = __round;
                __round = __round.wrapping_add(1);
                let __start = $crate::__sim_select_start!($mode, __r, 7);
                let mut __any = false;
                let mut __step = 0usize;
                while __step < 7 {
                    let __idx = (__start + __step) % 7;
                    __step += 1;
                    if __idx == 0 && !__disabled[0] {
                        let __guard: bool = $g0;
                        if __guard {
                            __any = true;
                            match ::core::future::Future::poll(
                                ::core::pin::Pin::as_mut(&mut __futs.0),
                                __cx,
                            ) {
                                ::core::task::Poll::Ready(__val) => {
                                    #[allow(unused_variables, unreachable_patterns)]
                                    let __matched = match &__val {
                                        $p0 => true,
                                        _ => false,
                                    };
                                    if __matched {
                                        return ::core::task::Poll::Ready(__Out::Arm0(__val));
                                    }
                                    __disabled[0] = true;
                                }
                                ::core::task::Poll::Pending => {}
                            }
                        }
                    }
                    if __idx == 1 && !__disabled[1] {
                        let __guard: bool = $g1;
                        if __guard {
                            __any = true;
                            match ::core::future::Future::poll(
                                ::core::pin::Pin::as_mut(&mut __futs.1),
                                __cx,
                            ) {
                                ::core::task::Poll::Ready(__val) => {
                                    #[allow(unused_variables, unreachable_patterns)]
                                    let __matched = match &__val {
                                        $p1 => true,
                                        _ => false,
                                    };
                                    if __matched {
                                        return ::core::task::Poll::Ready(__Out::Arm1(__val));
                                    }
                                    __disabled[1] = true;
                                }
                                ::core::task::Poll::Pending => {}
                            }
                        }
                    }
                    if __idx == 2 && !__disabled[2] {
                        let __guard: bool = $g2;
                        if __guard {
                            __any = true;
                            match ::core::future::Future::poll(
                                ::core::pin::Pin::as_mut(&mut __futs.2),
                                __cx,
                            ) {
                                ::core::task::Poll::Ready(__val) => {
                                    #[allow(unused_variables, unreachable_patterns)]
                                    let __matched = match &__val {
                                        $p2 => true,
                                        _ => false,
                                    };
                                    if __matched {
                                        return ::core::task::Poll::Ready(__Out::Arm2(__val));
                                    }
                                    __disabled[2] = true;
                                }
                                ::core::task::Poll::Pending => {}
                            }
                        }
                    }
                    if __idx == 3 && !__disabled[3] {
                        let __guard: bool = $g3;
                        if __guard {
                            __any = true;
                            match ::core::future::Future::poll(
                                ::core::pin::Pin::as_mut(&mut __futs.3),
                                __cx,
                            ) {
                                ::core::task::Poll::Ready(__val) => {
                                    #[allow(unused_variables, unreachable_patterns)]
                                    let __matched = match &__val {
                                        $p3 => true,
                                        _ => false,
                                    };
                                    if __matched {
                                        return ::core::task::Poll::Ready(__Out::Arm3(__val));
                                    }
                                    __disabled[3] = true;
                                }
                                ::core::task::Poll::Pending => {}
                            }
                        }
                    }
                    if __idx == 4 && !__disabled[4] {
                        let __guard: bool = $g4;
                        if __guard {
                            __any = true;
                            match ::core::future::Future::poll(
                                ::core::pin::Pin::as_mut(&mut __futs.4),
                                __cx,
                            ) {
                                ::core::task::Poll::Ready(__val) => {
                                    #[allow(unused_variables, unreachable_patterns)]
                                    let __matched = match &__val {
                                        $p4 => true,
                                        _ => false,
                                    };
                                    if __matched {
                                        return ::core::task::Poll::Ready(__Out::Arm4(__val));
                                    }
                                    __disabled[4] = true;
                                }
                                ::core::task::Poll::Pending => {}
                            }
                        }
                    }
                    if __idx == 5 && !__disabled[5] {
                        let __guard: bool = $g5;
                        if __guard {
                            __any = true;
                            match ::core::future::Future::poll(
                                ::core::pin::Pin::as_mut(&mut __futs.5),
                                __cx,
                            ) {
                                ::core::task::Poll::Ready(__val) => {
                                    #[allow(unused_variables, unreachable_patterns)]
                                    let __matched = match &__val {
                                        $p5 => true,
                                        _ => false,
                                    };
                                    if __matched {
                                        return ::core::task::Poll::Ready(__Out::Arm5(__val));
                                    }
                                    __disabled[5] = true;
                                }
                                ::core::task::Poll::Pending => {}
                            }
                        }
                    }
                    if __idx == 6 && !__disabled[6] {
                        let __guard: bool = $g6;
                        if __guard {
                            __any = true;
                            match ::core::future::Future::poll(
                                ::core::pin::Pin::as_mut(&mut __futs.6),
                                __cx,
                            ) {
                                ::core::task::Poll::Ready(__val) => {
                                    #[allow(unused_variables, unreachable_patterns)]
                                    let __matched = match &__val {
                                        $p6 => true,
                                        _ => false,
                                    };
                                    if __matched {
                                        return ::core::task::Poll::Ready(__Out::Arm6(__val));
                                    }
                                    __disabled[6] = true;
                                }
                                ::core::task::Poll::Pending => {}
                            }
                        }
                    }
                }
                if !__any || __disabled.iter().all(|__d| *__d) {
                    ::core::panic!("xqua-rs sim_select! all branches disabled");
                }
                ::core::task::Poll::Pending
            })
            .await
        };
        match __picked {
            __Out::Arm0(__v) =>
            {
                #[allow(unreachable_patterns)]
                match __v {
                    $p0 => $b0,
                    _ => ::core::panic!("xqua-rs sim_select! all branches disabled"),
                }
            }
            __Out::Arm1(__v) =>
            {
                #[allow(unreachable_patterns)]
                match __v {
                    $p1 => $b1,
                    _ => ::core::panic!("xqua-rs sim_select! all branches disabled"),
                }
            }
            __Out::Arm2(__v) =>
            {
                #[allow(unreachable_patterns)]
                match __v {
                    $p2 => $b2,
                    _ => ::core::panic!("xqua-rs sim_select! all branches disabled"),
                }
            }
            __Out::Arm3(__v) =>
            {
                #[allow(unreachable_patterns)]
                match __v {
                    $p3 => $b3,
                    _ => ::core::panic!("xqua-rs sim_select! all branches disabled"),
                }
            }
            __Out::Arm4(__v) =>
            {
                #[allow(unreachable_patterns)]
                match __v {
                    $p4 => $b4,
                    _ => ::core::panic!("xqua-rs sim_select! all branches disabled"),
                }
            }
            __Out::Arm5(__v) =>
            {
                #[allow(unreachable_patterns)]
                match __v {
                    $p5 => $b5,
                    _ => ::core::panic!("xqua-rs sim_select! all branches disabled"),
                }
            }
            __Out::Arm6(__v) =>
            {
                #[allow(unreachable_patterns)]
                match __v {
                    $p6 => $b6,
                    _ => ::core::panic!("xqua-rs sim_select! all branches disabled"),
                }
            }
        }
    }};
    ($mode:ident; { $p0:pat = $f0:expr_2021, if $g0:expr_2021 => $b0:expr_2021 } { $p1:pat = $f1:expr_2021, if $g1:expr_2021 => $b1:expr_2021 } { $p2:pat = $f2:expr_2021, if $g2:expr_2021 => $b2:expr_2021 } { $p3:pat = $f3:expr_2021, if $g3:expr_2021 => $b3:expr_2021 } { $p4:pat = $f4:expr_2021, if $g4:expr_2021 => $b4:expr_2021 } { $p5:pat = $f5:expr_2021, if $g5:expr_2021 => $b5:expr_2021 } { $p6:pat = $f6:expr_2021, if $g6:expr_2021 => $b6:expr_2021 } { $p7:pat = $f7:expr_2021, if $g7:expr_2021 => $b7:expr_2021 }) => {{
        #[allow(dead_code)]
        enum __Out<T0, T1, T2, T3, T4, T5, T6, T7> {
            Arm0(T0),
            Arm1(T1),
            Arm2(T2),
            Arm3(T3),
            Arm4(T4),
            Arm5(T5),
            Arm6(T6),
            Arm7(T7),
        }
        let __picked = {
            let mut __futs = (
                ::std::boxed::Box::pin($f0),
                ::std::boxed::Box::pin($f1),
                ::std::boxed::Box::pin($f2),
                ::std::boxed::Box::pin($f3),
                ::std::boxed::Box::pin($f4),
                ::std::boxed::Box::pin($f5),
                ::std::boxed::Box::pin($f6),
                ::std::boxed::Box::pin($f7),
            );
            let mut __disabled = [false; 8];
            let mut __round: u64 = 0;
            ::core::future::poll_fn(|__cx| {
                let __r = __round;
                __round = __round.wrapping_add(1);
                let __start = $crate::__sim_select_start!($mode, __r, 8);
                let mut __any = false;
                let mut __step = 0usize;
                while __step < 8 {
                    let __idx = (__start + __step) % 8;
                    __step += 1;
                    if __idx == 0 && !__disabled[0] {
                        let __guard: bool = $g0;
                        if __guard {
                            __any = true;
                            match ::core::future::Future::poll(
                                ::core::pin::Pin::as_mut(&mut __futs.0),
                                __cx,
                            ) {
                                ::core::task::Poll::Ready(__val) => {
                                    #[allow(unused_variables, unreachable_patterns)]
                                    let __matched = match &__val {
                                        $p0 => true,
                                        _ => false,
                                    };
                                    if __matched {
                                        return ::core::task::Poll::Ready(__Out::Arm0(__val));
                                    }
                                    __disabled[0] = true;
                                }
                                ::core::task::Poll::Pending => {}
                            }
                        }
                    }
                    if __idx == 1 && !__disabled[1] {
                        let __guard: bool = $g1;
                        if __guard {
                            __any = true;
                            match ::core::future::Future::poll(
                                ::core::pin::Pin::as_mut(&mut __futs.1),
                                __cx,
                            ) {
                                ::core::task::Poll::Ready(__val) => {
                                    #[allow(unused_variables, unreachable_patterns)]
                                    let __matched = match &__val {
                                        $p1 => true,
                                        _ => false,
                                    };
                                    if __matched {
                                        return ::core::task::Poll::Ready(__Out::Arm1(__val));
                                    }
                                    __disabled[1] = true;
                                }
                                ::core::task::Poll::Pending => {}
                            }
                        }
                    }
                    if __idx == 2 && !__disabled[2] {
                        let __guard: bool = $g2;
                        if __guard {
                            __any = true;
                            match ::core::future::Future::poll(
                                ::core::pin::Pin::as_mut(&mut __futs.2),
                                __cx,
                            ) {
                                ::core::task::Poll::Ready(__val) => {
                                    #[allow(unused_variables, unreachable_patterns)]
                                    let __matched = match &__val {
                                        $p2 => true,
                                        _ => false,
                                    };
                                    if __matched {
                                        return ::core::task::Poll::Ready(__Out::Arm2(__val));
                                    }
                                    __disabled[2] = true;
                                }
                                ::core::task::Poll::Pending => {}
                            }
                        }
                    }
                    if __idx == 3 && !__disabled[3] {
                        let __guard: bool = $g3;
                        if __guard {
                            __any = true;
                            match ::core::future::Future::poll(
                                ::core::pin::Pin::as_mut(&mut __futs.3),
                                __cx,
                            ) {
                                ::core::task::Poll::Ready(__val) => {
                                    #[allow(unused_variables, unreachable_patterns)]
                                    let __matched = match &__val {
                                        $p3 => true,
                                        _ => false,
                                    };
                                    if __matched {
                                        return ::core::task::Poll::Ready(__Out::Arm3(__val));
                                    }
                                    __disabled[3] = true;
                                }
                                ::core::task::Poll::Pending => {}
                            }
                        }
                    }
                    if __idx == 4 && !__disabled[4] {
                        let __guard: bool = $g4;
                        if __guard {
                            __any = true;
                            match ::core::future::Future::poll(
                                ::core::pin::Pin::as_mut(&mut __futs.4),
                                __cx,
                            ) {
                                ::core::task::Poll::Ready(__val) => {
                                    #[allow(unused_variables, unreachable_patterns)]
                                    let __matched = match &__val {
                                        $p4 => true,
                                        _ => false,
                                    };
                                    if __matched {
                                        return ::core::task::Poll::Ready(__Out::Arm4(__val));
                                    }
                                    __disabled[4] = true;
                                }
                                ::core::task::Poll::Pending => {}
                            }
                        }
                    }
                    if __idx == 5 && !__disabled[5] {
                        let __guard: bool = $g5;
                        if __guard {
                            __any = true;
                            match ::core::future::Future::poll(
                                ::core::pin::Pin::as_mut(&mut __futs.5),
                                __cx,
                            ) {
                                ::core::task::Poll::Ready(__val) => {
                                    #[allow(unused_variables, unreachable_patterns)]
                                    let __matched = match &__val {
                                        $p5 => true,
                                        _ => false,
                                    };
                                    if __matched {
                                        return ::core::task::Poll::Ready(__Out::Arm5(__val));
                                    }
                                    __disabled[5] = true;
                                }
                                ::core::task::Poll::Pending => {}
                            }
                        }
                    }
                    if __idx == 6 && !__disabled[6] {
                        let __guard: bool = $g6;
                        if __guard {
                            __any = true;
                            match ::core::future::Future::poll(
                                ::core::pin::Pin::as_mut(&mut __futs.6),
                                __cx,
                            ) {
                                ::core::task::Poll::Ready(__val) => {
                                    #[allow(unused_variables, unreachable_patterns)]
                                    let __matched = match &__val {
                                        $p6 => true,
                                        _ => false,
                                    };
                                    if __matched {
                                        return ::core::task::Poll::Ready(__Out::Arm6(__val));
                                    }
                                    __disabled[6] = true;
                                }
                                ::core::task::Poll::Pending => {}
                            }
                        }
                    }
                    if __idx == 7 && !__disabled[7] {
                        let __guard: bool = $g7;
                        if __guard {
                            __any = true;
                            match ::core::future::Future::poll(
                                ::core::pin::Pin::as_mut(&mut __futs.7),
                                __cx,
                            ) {
                                ::core::task::Poll::Ready(__val) => {
                                    #[allow(unused_variables, unreachable_patterns)]
                                    let __matched = match &__val {
                                        $p7 => true,
                                        _ => false,
                                    };
                                    if __matched {
                                        return ::core::task::Poll::Ready(__Out::Arm7(__val));
                                    }
                                    __disabled[7] = true;
                                }
                                ::core::task::Poll::Pending => {}
                            }
                        }
                    }
                }
                if !__any || __disabled.iter().all(|__d| *__d) {
                    ::core::panic!("xqua-rs sim_select! all branches disabled");
                }
                ::core::task::Poll::Pending
            })
            .await
        };
        match __picked {
            __Out::Arm0(__v) =>
            {
                #[allow(unreachable_patterns)]
                match __v {
                    $p0 => $b0,
                    _ => ::core::panic!("xqua-rs sim_select! all branches disabled"),
                }
            }
            __Out::Arm1(__v) =>
            {
                #[allow(unreachable_patterns)]
                match __v {
                    $p1 => $b1,
                    _ => ::core::panic!("xqua-rs sim_select! all branches disabled"),
                }
            }
            __Out::Arm2(__v) =>
            {
                #[allow(unreachable_patterns)]
                match __v {
                    $p2 => $b2,
                    _ => ::core::panic!("xqua-rs sim_select! all branches disabled"),
                }
            }
            __Out::Arm3(__v) =>
            {
                #[allow(unreachable_patterns)]
                match __v {
                    $p3 => $b3,
                    _ => ::core::panic!("xqua-rs sim_select! all branches disabled"),
                }
            }
            __Out::Arm4(__v) =>
            {
                #[allow(unreachable_patterns)]
                match __v {
                    $p4 => $b4,
                    _ => ::core::panic!("xqua-rs sim_select! all branches disabled"),
                }
            }
            __Out::Arm5(__v) =>
            {
                #[allow(unreachable_patterns)]
                match __v {
                    $p5 => $b5,
                    _ => ::core::panic!("xqua-rs sim_select! all branches disabled"),
                }
            }
            __Out::Arm6(__v) =>
            {
                #[allow(unreachable_patterns)]
                match __v {
                    $p6 => $b6,
                    _ => ::core::panic!("xqua-rs sim_select! all branches disabled"),
                }
            }
            __Out::Arm7(__v) =>
            {
                #[allow(unreachable_patterns)]
                match __v {
                    $p7 => $b7,
                    _ => ::core::panic!("xqua-rs sim_select! all branches disabled"),
                }
            }
        }
    }};
}

#[macro_export]
#[doc(hidden)]
macro_rules! __sim_select_dispatch {
    ($mode:ident; $b0:tt) => {
        $crate::__sim_select_n!($mode; $b0)
    };
    ($mode:ident; $b0:tt $b1:tt) => {
        $crate::__sim_select_n!($mode; $b0 $b1)
    };
    ($mode:ident; $b0:tt $b1:tt $b2:tt) => {
        $crate::__sim_select_n!($mode; $b0 $b1 $b2)
    };
    ($mode:ident; $b0:tt $b1:tt $b2:tt $b3:tt) => {
        $crate::__sim_select_n!($mode; $b0 $b1 $b2 $b3)
    };
    ($mode:ident; $b0:tt $b1:tt $b2:tt $b3:tt $b4:tt) => {
        $crate::__sim_select_n!($mode; $b0 $b1 $b2 $b3 $b4)
    };
    ($mode:ident; $b0:tt $b1:tt $b2:tt $b3:tt $b4:tt $b5:tt) => {
        $crate::__sim_select_n!($mode; $b0 $b1 $b2 $b3 $b4 $b5)
    };
    ($mode:ident; $b0:tt $b1:tt $b2:tt $b3:tt $b4:tt $b5:tt $b6:tt) => {
        $crate::__sim_select_n!($mode; $b0 $b1 $b2 $b3 $b4 $b5 $b6)
    };
    ($mode:ident; $b0:tt $b1:tt $b2:tt $b3:tt $b4:tt $b5:tt $b6:tt $b7:tt) => {
        $crate::__sim_select_n!($mode; $b0 $b1 $b2 $b3 $b4 $b5 $b6 $b7)
    };
}

#[macro_export]
#[doc(hidden)]
macro_rules! __sim_select_norm {
    ($mode:ident; [$($acc:tt)*];) => {
        $crate::__sim_select_dispatch!($mode; $($acc)*)
    };
    ($mode:ident; [$($acc:tt)*]; $pat:pat = $fut:expr_2021, if $guard:expr_2021 => $body:expr_2021, $($rest:tt)*) => {
        $crate::__sim_select_norm!($mode; [$($acc)* { $pat = $fut, if $guard => $body }]; $($rest)*)
    };
    ($mode:ident; [$($acc:tt)*]; $pat:pat = $fut:expr_2021 => $body:expr_2021, $($rest:tt)*) => {
        $crate::__sim_select_norm!($mode; [$($acc)* { $pat = $fut, if true => $body }]; $($rest)*)
    };
    ($mode:ident; [$($acc:tt)*]; $pat:pat = $fut:expr_2021, if $guard:expr_2021 => $body:expr_2021) => {
        $crate::__sim_select_norm!($mode; [$($acc)* { $pat = $fut, if $guard => $body }];)
    };
    ($mode:ident; [$($acc:tt)*]; $pat:pat = $fut:expr_2021 => $body:expr_2021) => {
        $crate::__sim_select_norm!($mode; [$($acc)* { $pat = $fut, if true => $body }];)
    };
}

#[macro_export]
macro_rules! sim_select {
    (biased; $($rest:tt)*) => {
        $crate::__sim_select_norm!(biased; []; $($rest)*)
    };
    ($($rest:tt)*) => {
        $crate::__sim_select_norm!(fair; []; $($rest)*)
    };
}

#[cfg(test)]
mod tests {
    use std::{
        future::Future,
        pin::Pin,
        sync::{
            Arc,
            atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering},
        },
        task::{Context, Poll},
    };

    use super::__macro_support::{
        MacroRunError, MacroSimOptions, run_std_sim, splitmix64_select_offset,
    };
    #[cfg(any(feature = "tokio_shim", feature = "kimojio_shim"))]
    use crate::node::NodeId;
    use crate::{
        driver::DriverError,
        entropy::{RngTraceLog, SimSeed},
        executor::{SimHandle, SleepPoll},
        kernel::{SimConfig, SimKernel},
    };

    fn block_on<T: 'static>(fut: impl Future<Output = T> + 'static) -> T {
        let mut kernel = SimKernel::with_seed_and_config(SimSeed(1), SimConfig::default());
        kernel
            .try_block_on(fut)
            .unwrap_or_else(|err| panic!("{err}"))
    }

    struct Counted {
        polls: Arc<AtomicUsize>,
        left: usize,
        value: u32,
    }

    impl Future for Counted {
        type Output = u32;

        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<u32> {
            let this = self.get_mut();
            this.polls.fetch_add(1, Ordering::SeqCst);
            if this.left == 0 {
                Poll::Ready(this.value)
            } else {
                this.left -= 1;
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }
    }

    fn counted(polls: &Arc<AtomicUsize>, left: usize, value: u32) -> Counted {
        Counted {
            polls: Arc::clone(polls),
            left,
            value,
        }
    }

    async fn yields(n: u32, value: u32) -> u32 {
        for _ in 0..n {
            crate::yield_now().await;
        }
        value
    }

    struct FarSleep {
        id: Option<u64>,
    }

    impl Future for FarSleep {
        type Output = ();

        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
            let this = self.get_mut();
            let handle = SimHandle::current();
            if let Some(id) = this.id {
                return match handle.poll_sleep(id, cx.waker()) {
                    SleepPoll::Fired => Poll::Ready(()),
                    SleepPoll::Pending | SleepPoll::Gone => Poll::Pending,
                };
            }
            let due = handle.now().0.saturating_add(60_000_000_000);
            this.id = handle.arm_sleep_until(due, cx.waker().clone());
            Poll::Pending
        }
    }

    impl Drop for FarSleep {
        fn drop(&mut self) {
            if let Some(id) = self.id.take()
                && let Ok(handle) = SimHandle::try_current()
            {
                handle.cancel_sleep(id);
            }
        }
    }

    struct Boom;

    impl Future for Boom {
        type Output = u8;

        fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<u8> {
            panic!("polled disabled branch");
        }
    }

    #[test]
    fn sim_join_asymmetric_yields_keep_tuple_order() {
        let (a, b) = block_on(async { crate::sim_join!(yields(0, 1u32), yields(3, 2)) });
        assert_eq!((a, b), (1, 2));
        let (a, b, c) =
            block_on(async { crate::sim_join!(yields(2, 10u32), yields(0, 20), yields(4, 30)) });
        assert_eq!((a, b, c), (10, 20, 30));
        let (a, b, c, d, e) = block_on(async {
            crate::sim_join!(
                yields(4, 1u32),
                yields(0, 2),
                yields(1, 3),
                yields(3, 4),
                yields(2, 5),
            )
        });
        assert_eq!((a, b, c, d, e), (1, 2, 3, 4, 5));
    }

    #[test]
    fn sim_join_does_not_repoll_ready_branches() {
        fn run(n: usize, left: &[usize], values: &[u32]) -> (Vec<u32>, Vec<usize>) {
            let polls: Vec<Arc<AtomicUsize>> =
                (0..n).map(|_| Arc::new(AtomicUsize::new(0))).collect();
            let out = match n {
                2 => {
                    let p0 = Arc::clone(&polls[0]);
                    let p1 = Arc::clone(&polls[1]);
                    let (l0, l1) = (left[0], left[1]);
                    let (v0, v1) = (values[0], values[1]);
                    let (a, b) = block_on(async move {
                        crate::sim_join!(counted(&p0, l0, v0), counted(&p1, l1, v1),)
                    });
                    vec![a, b]
                }
                3 => {
                    let p0 = Arc::clone(&polls[0]);
                    let p1 = Arc::clone(&polls[1]);
                    let p2 = Arc::clone(&polls[2]);
                    let (l0, l1, l2) = (left[0], left[1], left[2]);
                    let (v0, v1, v2) = (values[0], values[1], values[2]);
                    let (a, b, c) = block_on(async move {
                        crate::sim_join!(
                            counted(&p0, l0, v0),
                            counted(&p1, l1, v1),
                            counted(&p2, l2, v2),
                        )
                    });
                    vec![a, b, c]
                }
                5 => {
                    let p0 = Arc::clone(&polls[0]);
                    let p1 = Arc::clone(&polls[1]);
                    let p2 = Arc::clone(&polls[2]);
                    let p3 = Arc::clone(&polls[3]);
                    let p4 = Arc::clone(&polls[4]);
                    let (l0, l1, l2, l3, l4) = (left[0], left[1], left[2], left[3], left[4]);
                    let (v0, v1, v2, v3, v4) =
                        (values[0], values[1], values[2], values[3], values[4]);
                    let (a, b, c, d, e) = block_on(async move {
                        crate::sim_join!(
                            counted(&p0, l0, v0),
                            counted(&p1, l1, v1),
                            counted(&p2, l2, v2),
                            counted(&p3, l3, v3),
                            counted(&p4, l4, v4),
                        )
                    });
                    vec![a, b, c, d, e]
                }
                _ => unreachable!(),
            };
            let counts = polls.iter().map(|p| p.load(Ordering::SeqCst)).collect();
            (out, counts)
        }

        let (out, counts) = run(2, &[3, 0], &[10, 20]);
        assert_eq!(out, vec![10, 20]);
        assert_eq!(counts, vec![4, 1]);
        let (out, counts) = run(3, &[2, 0, 4], &[7, 8, 9]);
        assert_eq!(out, vec![7, 8, 9]);
        assert_eq!(counts, vec![3, 1, 5]);
        let (out, counts) = run(5, &[1, 0, 3, 2, 4], &[1, 2, 3, 4, 5]);
        assert_eq!(out, vec![1, 2, 3, 4, 5]);
        assert_eq!(counts, vec![2, 1, 4, 3, 5]);
    }

    #[test]
    fn sim_join_and_sim_select_cover_every_arity() {
        block_on(async {
            let (a,) = crate::sim_join!(std::future::ready(1u8));
            let (b, c) = crate::sim_join!(std::future::ready(2u8), std::future::ready(3u8));
            let (d, e, f) = crate::sim_join!(
                std::future::ready(4u8),
                std::future::ready(5u8),
                std::future::ready(6u8)
            );
            let (g, h, i, j) = crate::sim_join!(
                std::future::ready(7u8),
                std::future::ready(8u8),
                std::future::ready(9u8),
                std::future::ready(10u8)
            );
            let (k, l, m, n, o) = crate::sim_join!(
                std::future::ready(11u8),
                std::future::ready(12u8),
                std::future::ready(13u8),
                std::future::ready(14u8),
                std::future::ready(15u8)
            );
            let (p, q, r, s, t, u) = crate::sim_join!(
                std::future::ready(16u8),
                std::future::ready(17u8),
                std::future::ready(18u8),
                std::future::ready(19u8),
                std::future::ready(20u8),
                std::future::ready(21u8)
            );
            let (v, w, x, y, z, aa, ab) = crate::sim_join!(
                std::future::ready(22u8),
                std::future::ready(23u8),
                std::future::ready(24u8),
                std::future::ready(25u8),
                std::future::ready(26u8),
                std::future::ready(27u8),
                std::future::ready(28u8)
            );
            let (ac, ad, ae, af, ag, ah, ai, aj) = crate::sim_join!(
                std::future::ready(29u8),
                std::future::ready(30u8),
                std::future::ready(31u8),
                std::future::ready(32u8),
                std::future::ready(33u8),
                std::future::ready(34u8),
                std::future::ready(35u8),
                std::future::ready(36u8)
            );
            assert_eq!(a, 1);
            assert_eq!((b, c, d, e, f, g), (2, 3, 4, 5, 6, 7));
            assert_eq!(h.wrapping_add(i).wrapping_add(j), 8 + 9 + 10);
            assert_eq!(k, 11);
            assert_eq!(l + m + n + o, 12 + 13 + 14 + 15);
            assert_eq!(p, 16);
            assert_eq!(q + r + s + t + u, 17 + 18 + 19 + 20 + 21);
            assert_eq!(v, 22);
            assert_eq!(w + x + y + z + aa + ab, 23 + 24 + 25 + 26 + 27 + 28);
            assert_eq!(ac, 29);
            assert_eq!(
                ad + ae + af + ag + ah + ai + aj,
                30 + 31 + 32 + 33 + 34 + 35 + 36
            );

            let s1 = crate::sim_select! { biased; v = std::future::ready(1u8) => v };
            let s3 = crate::sim_select! {
                biased;
                v = std::future::ready(3u8) => v,
                _ = std::future::ready(0u8) => 0u8,
                _ = std::future::ready(0u8) => 0u8,
            };
            let s4 = crate::sim_select! {
                biased;
                v = std::future::ready(4u8) => v,
                _ = std::future::ready(0u8) => 0u8,
                _ = std::future::ready(0u8) => 0u8,
                _ = std::future::ready(0u8) => 0u8,
            };
            let s6 = crate::sim_select! {
                biased;
                v = std::future::ready(6u8) => v,
                _ = std::future::ready(0u8) => 0u8,
                _ = std::future::ready(0u8) => 0u8,
                _ = std::future::ready(0u8) => 0u8,
                _ = std::future::ready(0u8) => 0u8,
                _ = std::future::ready(0u8) => 0u8,
            };
            let s7 = crate::sim_select! {
                biased;
                v = std::future::ready(7u8) => v,
                _ = std::future::ready(0u8) => 0u8,
                _ = std::future::ready(0u8) => 0u8,
                _ = std::future::ready(0u8) => 0u8,
                _ = std::future::ready(0u8) => 0u8,
                _ = std::future::ready(0u8) => 0u8,
                _ = std::future::ready(0u8) => 0u8,
            };
            let s8 = crate::sim_select! {
                biased;
                v = std::future::ready(8u8) => v,
                _ = std::future::ready(0u8) => 0u8,
                _ = std::future::ready(0u8) => 0u8,
                _ = std::future::ready(0u8) => 0u8,
                _ = std::future::ready(0u8) => 0u8,
                _ = std::future::ready(0u8) => 0u8,
                _ = std::future::ready(0u8) => 0u8,
                _ = std::future::ready(0u8) => 0u8,
            };
            assert_eq!((s1, s3, s4, s6, s7, s8), (1, 3, 4, 6, 7, 8));
        });
    }

    #[test]
    fn sim_select_biased_guard_refutable_and_mutable_body() {
        let picked = block_on(async {
            crate::sim_select! {
                biased;
                a = std::future::ready(1u8) => a,
                b = std::future::ready(2u8) => b,
            }
        });
        assert_eq!(picked, 1);

        let slot = Arc::new(AtomicU8::new(0));
        let slot_a = Arc::clone(&slot);
        let slot_b = Arc::clone(&slot);
        let borrowed = block_on(async move {
            crate::sim_select! {
                biased;
                _ = std::future::ready(()) => {
                    slot_a.store(4, Ordering::SeqCst);
                    slot_a.load(Ordering::SeqCst)
                },
                _ = std::future::ready(()) => {
                    slot_b.store(5, Ordering::SeqCst);
                    slot_b.load(Ordering::SeqCst)
                },
            }
        });
        assert_eq!(borrowed, 4);
        assert_eq!(slot.load(Ordering::SeqCst), 4);

        let guarded = block_on(async {
            crate::sim_select! {
                a = Boom, if false => a,
                b = std::future::ready(9u8) => b,
            }
        });
        assert_eq!(guarded, 9);

        let refutable = block_on(async {
            crate::sim_select! {
                biased;
                Some(v) = std::future::ready(None::<u8>) => v,
                Some(v) = std::future::ready(Some(3u8)) => v,
            }
        });
        assert_eq!(refutable, 3);

        let mut kernel = SimKernel::with_seed_and_config(SimSeed(1), SimConfig::default());
        let err = kernel
            .try_block_on(async {
                crate::sim_select! {
                    a = std::future::ready(1u8), if false => a,
                    b = std::future::ready(2u8), if false => b,
                }
            })
            .unwrap_err();
        match err {
            DriverError::TaskPanicked { message, .. } => {
                assert!(
                    message.contains("xqua-rs sim_select! all branches disabled"),
                    "{message}"
                );
            }
            other => panic!("{other}"),
        }
    }

    #[test]
    fn sim_select_fair_rotation_is_seeded_replayable_and_digest_neutral() {
        fn fair(seed: u64) -> u8 {
            let mode = RngTraceLog::new_record().into_mode();
            let mut kernel =
                SimKernel::with_seed_and_config_traced(SimSeed(seed), SimConfig::default(), mode);
            let before = kernel.rng_trace_digest_hex();
            let got = kernel
                .try_block_on(async {
                    crate::sim_select! {
                        a = std::future::ready(1u8) => a,
                        b = std::future::ready(2u8) => b,
                    }
                })
                .unwrap();
            assert_eq!(before, kernel.rng_trace_digest_hex());
            got
        }

        let mut winners = std::collections::BTreeSet::new();
        for seed in 1..48 {
            let once = fair(seed);
            let twice = fair(seed);
            assert_eq!(once, twice);
            let idx = splitmix64_select_offset(seed, 0, 2);
            let expect = if idx == 0 { 1u8 } else { 2u8 };
            assert_eq!(once, expect);
            winners.insert(once);
            if idx == 1 {
                let biased = block_on(async {
                    let _ = seed;
                    crate::sim_select! {
                        biased;
                        a = std::future::ready(1u8) => a,
                        b = std::future::ready(2u8) => b,
                    }
                });
                assert_eq!(biased, 1);
            }
        }
        assert!(winners.len() > 1);
    }

    #[cfg(feature = "tokio_shim")]
    #[test]
    fn sim_select_drops_unselected_tokio_sleep() {
        let mut kernel = SimKernel::with_seed_and_config(SimSeed(4), SimConfig::default());
        let got = kernel
            .try_block_on(async {
                crate::sim_select! {
                    biased;
                    _ = crate::tokio_shim::time::sleep(std::time::Duration::from_secs(30)) => 0u8,
                    v = std::future::ready(7u8) => v,
                }
            })
            .unwrap();
        assert_eq!(got, 7);
        assert_eq!(kernel.handle().active_timer_count(&NodeId("n0".into())), 0);
    }

    #[cfg(feature = "kimojio_shim")]
    #[test]
    fn sim_select_drops_unselected_kimojio_sleep() {
        let opts = MacroSimOptions {
            suite: "kimojio_select_drop",
            seed: Some(4),
            ..MacroSimOptions::default()
        };
        let value = super::__macro_support::run_kimojio_shim_sim(opts, 0, || async {
            let got = crate::sim_select! {
                biased;
                Ok(()) = crate::kimojio_shim::operations::sleep(std::time::Duration::from_secs(30)) => 0u8,
                v = std::future::ready(7u8) => v,
            };
            assert_eq!(
                SimHandle::current().active_timer_count(&NodeId("n0".into())),
                0
            );
            got
        })
        .unwrap();
        assert_eq!(value, Some(7));
    }

    #[test]
    fn macro_runner_seed_override_limits_determinism_and_setup_panic() {
        let err = run_std_sim(
            MacroSimOptions {
                seeds: 0,
                ..MacroSimOptions::default()
            },
            || async {},
        )
        .unwrap_err();
        assert_eq!(err.to_string(), "seeds must be >= 1");
        let err = run_std_sim(
            MacroSimOptions {
                nodes: 0,
                ..MacroSimOptions::default()
            },
            || async {},
        )
        .unwrap_err();
        assert_eq!(err.to_string(), "nodes must be >= 1");
        let err = run_std_sim(
            MacroSimOptions {
                time_limit_ns: Some(0),
                ..MacroSimOptions::default()
            },
            || async {},
        )
        .unwrap_err();
        assert_eq!(err.to_string(), "time_limit_ns must be >= 1");

        let calls = AtomicU64::new(0);
        let value = run_std_sim(
            MacroSimOptions {
                suite: "eight",
                seed: Some(0x11),
                seeds: 8,
                check_determinism: true,
                ..MacroSimOptions::default()
            },
            || {
                calls.fetch_add(1, Ordering::SeqCst);
                async { 7u32 }
            },
        )
        .unwrap();
        assert_eq!(value, 7);
        assert_eq!(calls.load(Ordering::SeqCst), 16);

        let bump = AtomicU64::new(0);
        let err = run_std_sim(
            MacroSimOptions {
                suite: "nondet",
                seed: Some(3),
                check_determinism: true,
                ..MacroSimOptions::default()
            },
            || {
                let n = bump.fetch_add(1, Ordering::SeqCst);
                async move { n }
            },
        )
        .unwrap_err();
        let MacroRunError::Nondeterminism { banner, detail } = err else {
            panic!("expected nondeterminism");
        };
        assert_eq!(banner.fault_label, "nondeterminism_detected");
        assert!(detail.contains("output mismatch"), "{detail}");
        let rendered = MacroRunError::Nondeterminism {
            banner: banner.clone(),
            detail: detail.clone(),
        }
        .to_string();
        assert!(
            rendered.contains("fault=nondeterminism_detected"),
            "{rendered}"
        );
        assert!(rendered.contains(&banner.to_string()), "{rendered}");

        let err = run_std_sim(
            MacroSimOptions {
                suite: "time_limit_case",
                seed: Some(0x2a),
                time_limit_ns: Some(1),
                ..MacroSimOptions::default()
            },
            || FarSleep { id: None },
        )
        .unwrap_err();
        let text = err.to_string();
        assert!(text.contains("XQUA_SIM_SEED=0x000000000000002a"), "{text}");
        assert!(text.contains("suite=time_limit_case"), "{text}");
        assert!(text.contains("fault=time_limit_exceeded"), "{text}");
        assert!(matches!(
            err,
            MacroRunError::DriverFailure {
                source: DriverError::TimeLimitExceeded(_),
                ..
            }
        ));

        let err = run_std_sim(
            MacroSimOptions {
                suite: "setup",
                ..MacroSimOptions::default()
            },
            || {
                panic!("setup-boom");
                #[allow(unreachable_code)]
                std::future::ready(())
            },
        )
        .unwrap_err();
        let text = err.to_string();
        assert!(text.contains("setup-boom"), "{text}");
        assert!(text.contains("fault=task_panicked"), "{text}");
        assert!(matches!(err, MacroRunError::SetupPanicked { .. }));

        // `XQUA_SIM_SEED` overrides are covered by `tests/env_seed_override.rs`:
        // `std::env::set_var` is unsafe in edition 2024, and this crate forbids
        // unsafe code.
    }

    crate::xqua_sim_test!(fn std_macro_reads_default_seed() async {
        assert_eq!(crate::SimHandle::current().seed().0, 1);
    });

    crate::xqua_sim_test!(
        seed = 0x2a,
        fn std_macro_explicit_seed() async {
            assert_eq!(crate::SimHandle::current().seed().0, 0x2a);
        }
    );

    crate::xqua_sim_test!(
        seeds = 8,
        check_determinism = true,
        seed = 0x11,
        fn std_macro_eight_seeds_are_deterministic() async {}
    );

    crate::xqua_sim_test!(fn std_macro_result_ok() -> Result<(), String> async {
        Ok::<(), String>(())
    });

    #[cfg(feature = "tokio_shim")]
    crate::xqua_sim_test!(
        runtime = tokio_shim,
        seed = 9,
        fn tokio_macro_mode() async {
            crate::tokio_shim::time::sleep(std::time::Duration::from_nanos(1)).await;
            assert_eq!(crate::tokio_shim::Handle::current().seed().0, 9);
        }
    );

    #[cfg(feature = "kimojio_shim")]
    crate::xqua_sim_test!(
        runtime = kimojio_shim,
        seed = 6,
        fn kimojio_macro_local_rc() async {
            let cell = std::rc::Rc::new(std::cell::RefCell::new(1u32));
            *cell.borrow_mut() += 1;
            assert_eq!(*cell.borrow(), 2);
            assert_eq!(crate::SimHandle::current().seed().0, 6);
        }
    );

    crate::xqua_sim_main!(seed = 3, async {});

    #[test]
    fn xqua_sim_main_runs() {
        main();
    }
}
