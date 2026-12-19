//! `fila` binary entry point: parse args, call the library, render once.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::Result;
use clap::{Args, Parser, Subcommand, ValueEnum};
use tracing_subscriber::{fmt, prelude::*, EnvFilter};

use fila_cli::brahm::{self, ScanRequest};
// `demongrep` below is shadowed by `fila_cli::demongrep`; the crate path is explicit.
use ::demongrep::embed::ModelType;
use fila_cli::demongrep::{self, IndexRequest, ModelChoice, SearchRequest, StatsProducts};
use fila_cli::model::{self, ModelKind};
use fila_cli::render;
use fila_cli::unify;

#[derive(Parser, Debug)]
#[command(
    name = "fila",
    version,
    about = "filament ultralight code analysis"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,

    /// Verbose diagnostic logging on stderr
    #[arg(short, long, global = true)]
    verbose: bool,

    /// Suppress non-essential output (implied by --format json)
    #[arg(short, long, global = true)]
    quiet: bool,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Search an indexed codebase using natural language
    Search(SearchArgs),

    /// Find callers by name, including callbacks and nested functions
    Callers(CallersArgs),

    /// Build or update the semantic index for a repository
    Index(IndexArgs),

    /// Repository report: structure, architecture graph, and index statistics
    Report(ReportArgs),

    /// Trace blast radius / dependencies using natural-language search
    Trace(TraceArgs),

    /// List, download, and inspect embedding/reranker models
    Model(ModelArgs),
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
enum OutputFormat {
    Text,
    Json,
}

#[derive(Args, Debug)]
struct SearchArgs {
    /// Natural-language query (e.g. "where do we handle authentication?")
    query: String,

    /// Output format; json emits exactly one machine-readable document
    #[arg(short, long, value_enum, default_value = "text")]
    format: OutputFormat,

    /// Maximum total results
    #[arg(short = 'm', long, default_value = "25")]
    max_results: usize,

    /// Maximum matches shown per file (text format)
    #[arg(long, default_value = "1")]
    per_file: usize,

    /// Show full chunk content instead of snippets (text format)
    #[arg(short, long)]
    content: bool,

    /// Include timing breakdown
    #[arg(long)]
    scores: bool,

    /// Show file paths only, like grep -l (text format)
    #[arg(long)]
    compact: bool,

    /// Force re-index of changed files before searching
    #[arg(short, long)]
    sync: bool,

    /// Repository to search (defaults to the current directory)
    #[arg(long)]
    path: Option<PathBuf>,

    /// Embedding model override (must match the index's model)
    #[arg(long)]
    model: Option<String>,

    /// Use vector-only search (disable hybrid FTS)
    #[arg(long)]
    vector_only: bool,

    /// RRF k parameter for score fusion
    #[arg(long, default_value = "20")]
    rrf_k: f32,

    /// Enable neural reranking (slower, more accurate)
    #[arg(long)]
    rerank: bool,

    /// Number of top results to rerank
    #[arg(long, default_value = "50")]
    rerank_top: usize,

    /// Filter results to files under this path (e.g. "src/")
    #[arg(long)]
    filter_path: Option<String>,

    /// Expand each hit with graph neighbors (callers, callees, siblings) via brahm
    #[arg(long)]
    expand: bool,
}

#[derive(Args, Debug)]
struct IndexArgs {
    /// Repository to index (defaults to the current directory)
    path: Option<PathBuf>,

    /// Output format; json emits exactly one machine-readable document
    #[arg(short, long, value_enum, default_value = "text")]
    format: OutputFormat,

    /// Report what would be indexed without writing anything
    #[arg(long)]
    dry_run: bool,

    /// Index into the shared global store instead of <repo>/.fila.db
    #[arg(short = 'g', long)]
    global: bool,

    /// Embedding model to use
    #[arg(long)]
    model: Option<String>,

    /// Feed brahm symbol context into chunks before embedding (changes embeddings;
    /// re-index when toggling)
    #[arg(long)]
    enrich: bool,
}

#[derive(Args, Debug)]
struct ReportArgs {
    /// Repository to report on (defaults to the current directory)
    repository: Option<PathBuf>,

    /// Output format; json emits a compact summary document, text renders the report
    #[arg(short, long, value_enum, default_value = "text")]
    format: OutputFormat,

    /// Directory to write full brahm report artifacts into (creates it if missing)
    #[arg(short, long)]
    output: Option<PathBuf>,

    /// Additional directories/files/glob patterns to exclude
    #[arg(short, long)]
    exclude: Vec<String>,

    /// Path to a specific brahm.toml configuration
    #[arg(short, long)]
    config: Option<PathBuf>,

    /// Skip BLAKE3 file fingerprinting
    #[arg(long)]
    no_hash: bool,

    /// Follow symlinks during the scan (off by default for security)
    #[arg(long)]
    follow_symlinks: bool,

    /// Skip the demongrep index statistics section
    #[arg(long)]
    no_index: bool,
}

#[derive(Args, Debug)]
struct TraceArgs {
    /// Natural-language query whose hits seed the traversal
    query: String,

    /// Repository to search and analyze (defaults to the current directory)
    #[arg(long)]
    path: Option<PathBuf>,

    /// Output format; json emits exactly one machine-readable document
    #[arg(short, long, value_enum, default_value = "text")]
    format: OutputFormat,

    /// Search results used as seeds
    #[arg(short = 'm', long, default_value = "10")]
    max_results: usize,

    /// Maximum traversal depth (unbounded by default)
    #[arg(long)]
    depth: Option<usize>,

    /// Also seed from detected entry points
    #[arg(long)]
    entry_points: bool,
}

#[derive(Args, Debug)]
struct CallersArgs {
    /// Exact function or method name
    name: String,

    /// Repository to analyze (defaults to the current directory)
    #[arg(long)]
    path: Option<PathBuf>,

    /// Output format; json emits exactly one machine-readable document
    #[arg(short, long, value_enum, default_value = "text")]
    format: OutputFormat,
}

#[derive(Args, Debug)]
struct ModelArgs {
    #[command(subcommand)]
    action: Option<ModelAction>,

    /// Output format; json emits exactly one machine-readable document
    #[arg(short, long, value_enum, default_value = "text", global = true)]
    format: OutputFormat,
}

impl ModelArgs {
    /// Bare `fila model` behaves like `fila model list`.
    fn action(&self) -> ModelAction {
        self.action.clone().unwrap_or(ModelAction::List)
    }
}

#[derive(Subcommand, Clone, Debug)]
enum ModelAction {
    /// Table of every model with its cache status (the default action)
    List,

    /// Download a model into the filament cache (default: the default embedding model)
    Download {
        /// Model short name (see `fila model list`); defaults to the default model
        name: Option<String>,
    },

    /// Print the model cache directory (for scripts and CI)
    Path,
}

/// Initialize tracing once; skipped entirely for `--format json` and `--quiet`.
fn init_logging(verbose: bool, quiet: bool, format: OutputFormat) {
    if quiet || format == OutputFormat::Json {
        return;
    }
    let filter = if verbose {
        EnvFilter::new("info")
    } else {
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"))
    };
    let _ = tracing_subscriber::registry()
        .with(fmt::layer().with_writer(std::io::stderr).with_target(false).compact())
        .with(filter)
        .try_init();
}

/// Belt-and-suspenders offline flag: a no-op in hf-hub 0.5.0 (which has no
/// offline mode), but a hard guarantee if a future hf-hub honors it. The real
/// enforcement is the cache preflight inside the data layer
/// (`demongrep::index`/`search`, which know the resolved model).
fn set_offline_flag() {
    unsafe { std::env::set_var("HF_HUB_OFFLINE", "1") };
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();

    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<()> {
    let format = match &cli.command {
        Command::Search(a) => a.format,
        Command::Index(a) => a.format,
        Command::Report(a) => a.format,
        Command::Trace(a) => a.format,
        Command::Callers(a) => a.format,
        Command::Model(a) => a.format,
    };
    init_logging(cli.verbose, cli.quiet, format);
    // dgrep prints progress to stdout; keep it out of quiet runs and JSON documents.
    ::demongrep::output::set_quiet(cli.quiet || format == OutputFormat::Json);

    match cli.command {
        Command::Search(args) => run_search(&args).await,
        Command::Index(args) => run_index(&args).await,
        Command::Report(args) => run_report(&args).await,
        Command::Trace(args) => run_trace(&args).await,
        Command::Callers(args) => run_callers(&args).await,
        Command::Model(args) => run_model(&args),
    }
}

async fn run_search(args: &SearchArgs) -> Result<()> {
    let model = ModelChoice { requested: args.model.as_deref() }.resolve()?;
    set_offline_flag();
    let req = SearchRequest {
        query: args.query.clone(),
        max_results: args.max_results,
        per_file: args.per_file,
        sync: args.sync,
        path: args.path.clone(),
        filter_path: args.filter_path.clone(),
        model,
        vector_only: args.vector_only,
        rrf_k: args.rrf_k,
        rerank: args.rerank,
        rerank_top: args.rerank_top,
    };

    let products = demongrep::search(&req, args.scores).await?;
    if args.expand {
        let repo = args.path.clone().unwrap_or_else(|| std::path::PathBuf::from("."));
        let joined = unify::JoinedIndex::load(&repo).await?;
        let expanded = joined.expand_all(&products.results);
        match args.format {
            OutputFormat::Json => render::expanded_search_json(&products.query, &expanded),
            OutputFormat::Text => render::expanded_search_text(&expanded, args.scores),
        }
    } else {
        match args.format {
            OutputFormat::Json => render::search_json(&products),
            OutputFormat::Text => {
                render::search_text(&products, args.content, args.compact, args.scores)
            }
        }
    }
}

async fn run_index(args: &IndexArgs) -> Result<()> {
    let model = ModelChoice { requested: args.model.as_deref() }.resolve()?;
    set_offline_flag();
    let req = IndexRequest {
        path: args.path.clone(),
        dry_run: args.dry_run,
        global: args.global,
        model,
        enrich: args.enrich,
    };

    let products = demongrep::index(&req).await?;
    match args.format {
        OutputFormat::Json => render::index_json(&products),
        OutputFormat::Text => render::index_text(&products),
    }
}

async fn run_trace(args: &TraceArgs) -> Result<()> {
    let repo = args.path.clone().unwrap_or_else(|| std::path::PathBuf::from("."));
    set_offline_flag();
    let products =
        unify::trace(&repo, &args.query, args.max_results, args.depth, args.entry_points).await?;
    match args.format {
        OutputFormat::Json => render::trace_json(&products),
        OutputFormat::Text => render::trace_text(&products),
    }
}

async fn run_callers(args: &CallersArgs) -> Result<()> {
    let repo = args.path.as_deref().unwrap_or_else(|| Path::new("."));
    let index = unify::JoinedIndex::load(repo).await?;
    let definitions = index.callers(&args.name);
    match args.format {
        OutputFormat::Json => render::callers_json(&args.name, &definitions),
        OutputFormat::Text => render::callers_text(&args.name, &definitions),
    }
}

fn run_model(args: &ModelArgs) -> Result<()> {
    let format = args.format;
    match args.action() {
        ModelAction::List => {
            let entries = model::list()?;
            match format {
                OutputFormat::Json => render::model_list_json(
                    &model::effective_cache_dir(),
                    std::env::var_os("HF_HUB_OFFLINE").is_some(),
                    &entries,
                ),
                OutputFormat::Text => render::model_list_text(&model::effective_cache_dir(), &entries),
            }
        }
        ModelAction::Download { name } => {
            let kind = resolve_model_kind(name.as_deref())?;
            let model_name = kind.name();
            let (cache_dir, bytes) = model::download(kind)?;
            match format {
                OutputFormat::Json => render::model_download_json(model_name, &cache_dir, bytes),
                OutputFormat::Text => render::model_download_text(model_name, &cache_dir, bytes),
            }
        }
        ModelAction::Path => {
            println!("{}", model::effective_cache_dir().display());
            Ok(())
        }
    }
}

/// Resolve a `fila model download` name; no argument means the default embedding model.
fn resolve_model_kind(name: Option<&str>) -> Result<ModelKind> {
    match name {
        None => Ok(ModelKind::embed(ModelType::default())),
        Some(name) => ModelKind::from_name(name).ok_or_else(|| {
            let valid: Vec<&str> = ModelKind::all().iter().map(|k| k.name()).collect();
            anyhow::anyhow!("unknown model '{name}'; valid models: {}", valid.join(", "))
        }),
    }
}

/// Index statistics for the unified report; `None` when no index exists for the repo.
async fn index_stats(repo: &Path) -> Option<StatsProducts> {
    match demongrep::stats(Some(repo.to_path_buf())).await {
        Ok(products) => Some(products),
        Err(err) => {
            tracing::debug!("no demongrep index stats for {}: {err:#}", repo.display());
            None
        }
    }
}

async fn run_report(args: &ReportArgs) -> Result<()> {
    let req = ScanRequest {
        repository: args.repository.clone().unwrap_or_else(|| PathBuf::from(".")),
        config: args.config.clone(),
        exclude: args.exclude.clone(),
        no_hash: args.no_hash,
        follow_symlinks: args.follow_symlinks,
        arch: true,
    };

    let products = brahm::analyze(&req).await?;
    let index = if args.no_index { None } else { index_stats(&products.repository).await };

    match args.format {
        OutputFormat::Json => {
            if let Some(dir) = &args.output {
                std::fs::create_dir_all(dir)?;
                brahm::dump(&products, brahm::ReportTarget::Directory(dir)).await?;
            }
            render::report_json(&brahm::summarize(&products), index.as_ref())
        }
        OutputFormat::Text => {
            if let Some(dir) = &args.output {
                std::fs::create_dir_all(dir)?;
                brahm::dump(&products, brahm::ReportTarget::Directory(dir)).await?;
            } else {
                brahm::dump(&products, brahm::ReportTarget::Stdout).await?;
                match &index {
                    Some(products) => render::index_stats_text(products)?,
                    None => println!("Index statistics: none (no demongrep index for this repository)"),
                }
            }
            Ok(())
        }
    }
}