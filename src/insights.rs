use crate::config::SwapConfig;
use crate::db::{DailyRollup, StateDb, TrafficSummary, TransferSummary};
use crate::engine::acquire_read_lock;
use crate::scan::{build_globset, scan_drive};
use crate::size::ByteSize;
use anyhow::Result;
use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Fixed 12-category coarse file classification enum.
/// Unrecognized or proprietary extensions strictly map to `Other` so raw extensions never leak.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum FileCategory {
    #[serde(rename = "video")]
    Video,
    #[serde(rename = "images")]
    Images,
    #[serde(rename = "ml_weights")]
    MlWeights,
    #[serde(rename = "tabular_data")]
    TabularData,
    #[serde(rename = "audio")]
    Audio,
    #[serde(rename = "archives_compressed")]
    ArchivesCompressed,
    #[serde(rename = "documents_text")]
    DocumentsText,
    #[serde(rename = "databases_binary")]
    DatabasesBinary,
    #[serde(rename = "3d_assets")]
    Assets3d,
    #[serde(rename = "structured_text")]
    StructuredText,
    #[serde(rename = "code_web")]
    CodeWeb,
    #[serde(rename = "other")]
    Other,
}

impl FileCategory {
    #[cfg(test)]
    pub const ALL: [Self; 12] = [
        Self::Video,
        Self::Images,
        Self::MlWeights,
        Self::TabularData,
        Self::Audio,
        Self::ArchivesCompressed,
        Self::DocumentsText,
        Self::DatabasesBinary,
        Self::Assets3d,
        Self::StructuredText,
        Self::CodeWeb,
        Self::Other,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Video => "video",
            Self::Images => "images",
            Self::MlWeights => "ml_weights",
            Self::TabularData => "tabular_data",
            Self::Audio => "audio",
            Self::ArchivesCompressed => "archives_compressed",
            Self::DocumentsText => "documents_text",
            Self::DatabasesBinary => "databases_binary",
            Self::Assets3d => "3d_assets",
            Self::StructuredText => "structured_text",
            Self::CodeWeb => "code_web",
            Self::Other => "other",
        }
    }
}

/// Five coarse age buckets: `<24h`, `1-7d`, `7-14d`, `14-30d`, `30d+`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum AgeBucket {
    #[serde(rename = "<24h")]
    Lt24h,
    #[serde(rename = "1-7d")]
    D1To7,
    #[serde(rename = "7-14d")]
    D7To14,
    #[serde(rename = "14-30d")]
    D14To30,
    #[serde(rename = "30d+")]
    D30Plus,
}

impl AgeBucket {
    pub const ALL: [Self; 5] = [
        Self::Lt24h,
        Self::D1To7,
        Self::D7To14,
        Self::D14To30,
        Self::D30Plus,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Lt24h => "<24h",
            Self::D1To7 => "1-7d",
            Self::D7To14 => "7-14d",
            Self::D14To30 => "14-30d",
            Self::D30Plus => "30d+",
        }
    }

    pub fn from_age_secs(age_secs: f64) -> Self {
        let days = (age_secs.max(0.0)) / 86_400.0;
        if days < 1.0 {
            Self::Lt24h
        } else if days < 7.0 {
            Self::D1To7
        } else if days < 14.0 {
            Self::D7To14
        } else if days < 30.0 {
            Self::D14To30
        } else {
            Self::D30Plus
        }
    }
}

/// Eight coarse file-size buckets capturing filesystem shape without leaking exact sizes.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum SizeBucket {
    #[serde(rename = "<4KiB")]
    Lt4K,
    #[serde(rename = "4-64KiB")]
    K4To64,
    #[serde(rename = "64KiB-1MiB")]
    K64To1M,
    #[serde(rename = "1-16MiB")]
    M1To16,
    #[serde(rename = "16-128MiB")]
    M16To128,
    #[serde(rename = "128MiB-1GiB")]
    M128To1G,
    #[serde(rename = "1-10GiB")]
    G1To10,
    #[serde(rename = "10GiB+")]
    G10Plus,
}

impl SizeBucket {
    pub const ALL: [Self; 8] = [
        Self::Lt4K,
        Self::K4To64,
        Self::K64To1M,
        Self::M1To16,
        Self::M16To128,
        Self::M128To1G,
        Self::G1To10,
        Self::G10Plus,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Lt4K => "<4KiB",
            Self::K4To64 => "4-64KiB",
            Self::K64To1M => "64KiB-1MiB",
            Self::M1To16 => "1-16MiB",
            Self::M16To128 => "16-128MiB",
            Self::M128To1G => "128MiB-1GiB",
            Self::G1To10 => "1-10GiB",
            Self::G10Plus => "10GiB+",
        }
    }

    pub fn from_bytes(b: u64) -> Self {
        const K4: u64 = 4 << 10;
        const K64: u64 = 64 << 10;
        const M1: u64 = 1 << 20;
        const M16: u64 = 16 << 20;
        const M128: u64 = 128 << 20;
        const G1: u64 = 1 << 30;
        const G10: u64 = 10 << 30;
        if b < K4 {
            Self::Lt4K
        } else if b < K64 {
            Self::K4To64
        } else if b < M1 {
            Self::K64To1M
        } else if b < M16 {
            Self::M1To16
        } else if b < M128 {
            Self::M16To128
        } else if b < G1 {
            Self::M128To1G
        } else if b < G10 {
            Self::G1To10
        } else {
            Self::G10Plus
        }
    }
}

/// Strictly map any path to a curated public allowlist of 140+ real-world extensions
/// (covering video, cinema RAW, images, ML weights, world models / 3D splats, tabular/Excel,
/// databases, audio, documents, archives, CAD/GIS, structured text, and code).
/// Any custom, proprietary, or unrecognized extension ALWAYS collapses to `"other"`.
pub fn classify_allowlisted_ext(path: &str) -> &'static str {
    let fname = Path::new(path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(path)
        .to_ascii_lowercase();

    if fname.ends_with(".tar.zst") {
        return "tar.zst";
    }
    if fname.ends_with(".tar.gz") {
        return "tar.gz";
    }
    if fname.ends_with(".tar.xz") {
        return "tar.xz";
    }
    if fname.ends_with(".tar.bz2") {
        return "tar.bz2";
    }

    let Some(ext) = Path::new(&fname).extension().and_then(|s| s.to_str()) else {
        return "other";
    };

    match ext {
        // Video & cinema RAW
        "mp4" => "mp4",
        "mov" => "mov",
        "m4v" => "m4v",
        "mkv" => "mkv",
        "webm" => "webm",
        "mxf" => "mxf",
        "r3d" => "r3d",
        "braw" => "braw",
        "avi" => "avi",
        "m2ts" => "m2ts",
        "hevc" | "h265" => "hevc",
        "h264" => "h264",
        "prores" => "prores",
        "ari" => "ari",
        // Images, VFX & camera RAW
        "png" => "png",
        "jpg" | "jpeg" => "jpg",
        "webp" => "webp",
        "avif" => "avif",
        "heic" | "heif" => "heic",
        "jxl" => "jxl",
        "exr" => "exr",
        "dpx" => "dpx",
        "hdr" => "hdr",
        "tiff" | "tif" => "tiff",
        "psd" | "psb" => "psd",
        "svg" => "svg",
        "gif" => "gif",
        "bmp" => "bmp",
        "dng" => "dng",
        "cr2" | "cr3" => "cr3",
        "arw" => "arw",
        "nef" => "nef",
        "raw" => "raw",
        "dds" => "dds",
        "ktx" | "ktx2" => "ktx2",
        // ML weights, tensors & scientific arrays
        "safetensors" => "safetensors",
        "gguf" => "gguf",
        "ggml" => "ggml",
        "pt" | "pth" => "pt",
        "onnx" => "onnx",
        "ckpt" => "ckpt",
        "mlmodel" => "mlmodel",
        "mlx" => "mlx",
        "lance" => "lance",
        "zarr" => "zarr",
        "mcap" => "mcap",
        "bag" => "bag",
        "b3dm" => "b3dm",
        "tflite" => "tflite",
        "lora" => "lora",
        "trt" => "trt",
        "h5" | "hdf5" => "hdf5",
        "keras" => "keras",
        "npy" => "npy",
        "npz" => "npz",
        "pkl" | "pickle" => "pkl",
        "joblib" => "joblib",
        "nc" | "nc4" => "netcdf",
        "fits" => "fits",
        // Tabular, spreadsheets & Excel
        "parquet" => "parquet",
        "arrow" | "feather" | "ipc" => "arrow",
        "avro" => "avro",
        "orc" => "orc",
        "csv" => "csv",
        "tsv" => "tsv",
        "xlsx" => "xlsx",
        "xls" => "xls",
        "ods" => "ods",
        "numbers" => "numbers",
        "dta" => "dta",
        "rds" | "rdata" => "rds",
        // Databases
        "duckdb" => "duckdb",
        "sqlite" | "sqlite3" | "db" => "sqlite",
        "lmdb" => "lmdb",
        "sst" | "ldb" => "sst",
        // 3D, Gaussian splats, world models & CAD
        "glb" | "gltf" => "glb",
        "usd" | "usda" | "usdc" | "usdz" => "usd",
        "blend" => "blend",
        "fbx" => "fbx",
        "obj" => "obj",
        "stl" => "stl",
        "ply" => "ply",
        "splat" => "splat",
        "ksplat" => "ksplat",
        "spz" => "spz",
        "sog" => "sog",
        "vrm" => "vrm",
        "vdb" => "vdb",
        "abc" => "abc",
        "dae" => "dae",
        "step" | "stp" => "step",
        "dwg" => "dwg",
        "dxf" => "dxf",
        // Geospatial / GIS
        "geojson" => "geojson",
        "gpkg" => "gpkg",
        "shp" => "shp",
        // Audio
        "wav" => "wav",
        "flac" => "flac",
        "mp3" => "mp3",
        "ogg" | "opus" => "ogg",
        "m4a" | "aac" => "m4a",
        "aif" | "aiff" => "aiff",
        "mid" | "midi" => "mid",
        // Archives & packages
        "zip" => "zip",
        "tar" => "tar",
        "gz" | "tgz" => "gz",
        "zst" | "tzst" => "zst",
        "bz2" | "tbz2" => "bz2",
        "xz" | "txz" => "xz",
        "lz4" => "lz4",
        "7z" => "7z",
        "rar" => "rar",
        "dmg" => "dmg",
        "iso" => "iso",
        "whl" => "whl",
        // Documents & subtitles
        "pdf" => "pdf",
        "md" | "markdown" => "md",
        "txt" => "txt",
        "rtf" => "rtf",
        "tex" => "tex",
        "docx" => "docx",
        "doc" => "doc",
        "pptx" => "pptx",
        "ppt" => "ppt",
        "key" => "key",
        "pages" => "pages",
        "epub" => "epub",
        "srt" => "srt",
        "vtt" => "vtt",
        // Structured text & config
        "json" => "json",
        "jsonl" | "ndjson" => "jsonl",
        "yaml" | "yml" => "yaml",
        "toml" => "toml",
        "xml" => "xml",
        "sql" => "sql",
        "graphql" | "gql" => "graphql",
        "proto" => "proto",
        "tf" | "hcl" => "tf",
        // Code & web
        "rs" => "rs",
        "py" | "pyi" => "py",
        "ipynb" => "ipynb",
        "ts" | "tsx" | "mts" => "ts",
        "js" | "jsx" | "mjs" | "cjs" => "js",
        "go" => "go",
        "c" | "cpp" | "cc" | "h" | "hpp" => "cpp",
        "java" => "java",
        "kt" | "kts" => "kt",
        "swift" => "swift",
        "cs" => "cs",
        "rb" => "rb",
        "php" => "php",
        "zig" => "zig",
        "lua" => "lua",
        "r" => "r",
        "jl" => "jl",
        "html" | "htm" => "html",
        "css" | "scss" | "sass" => "css",
        "sh" | "bash" | "zsh" => "sh",
        "wasm" => "wasm",
        "nix" => "nix",
        "sol" => "sol",
        _ => "other",
    }
}

/// Strictly map any relative path / filename to one of the 12 fixed coarse categories.
pub fn classify_path(path: &str) -> FileCategory {
    let fname = Path::new(path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(path)
        .to_ascii_lowercase();

    for compound in [".tar.gz", ".tar.zst", ".tar.bz2", ".tar.xz", ".tar.lz4"] {
        if fname.ends_with(compound) {
            return FileCategory::ArchivesCompressed;
        }
    }

    if matches!(fname.as_str(), "dockerfile" | "makefile" | "cmakelists.txt") {
        return FileCategory::CodeWeb;
    }

    let Some(ext) = Path::new(&fname).extension().and_then(|s| s.to_str()) else {
        return FileCategory::Other;
    };

    match ext {
        "mp4" | "mov" | "m4v" | "mkv" | "webm" | "avi" | "wmv" | "flv" | "mpg" | "mpeg"
        | "m2ts" | "ogv" | "3gp" | "mxf" | "r3d" | "braw" | "ari" | "prores" | "vob" | "hevc"
        | "h264" | "h265" => FileCategory::Video,

        "png" | "jpg" | "jpeg" | "webp" | "avif" | "gif" | "bmp" | "tif" | "tiff" | "heic"
        | "heif" | "exr" | "hdr" | "dpx" | "psd" | "psb" | "xcf" | "raw" | "cr2" | "cr3"
        | "nef" | "arw" | "dng" | "ico" | "icns" | "jp2" | "jxl" | "svg" | "tga" | "dds"
        | "ktx" | "ktx2" => FileCategory::Images,

        "safetensors" | "pt" | "pth" | "ckpt" | "onnx" | "gguf" | "ggml" | "mlmodel" | "mlx"
        | "tflite" | "h5" | "hdf5" | "keras" | "joblib" | "npy" | "npz" | "pkl" | "pickle"
        | "trt" | "lora" | "pb" => FileCategory::MlWeights,

        "parquet" | "csv" | "tsv" | "arrow" | "feather" | "ipc" | "orc" | "avro" | "xlsx"
        | "xls" | "ods" | "numbers" | "dta" | "sav" | "sas7bdat" | "rdata" | "rds" | "fits"
        | "nc" | "nc4" | "lance" | "zarr" | "mcap" | "bag" => FileCategory::TabularData,

        "wav" | "flac" | "mp3" | "aac" | "m4a" | "ogg" | "opus" | "aif" | "aiff" | "wma"
        | "alac" | "mid" | "midi" | "caf" | "ac3" | "dts" | "pcm" => FileCategory::Audio,

        "zip" | "tar" | "gz" | "tgz" | "bz2" | "tbz2" | "xz" | "txz" | "zst" | "tzst" | "7z"
        | "rar" | "lz4" | "lzma" | "br" | "cab" | "iso" | "dmg" | "deb" | "rpm" | "whl" | "jar"
        | "war" | "apk" | "ipa" => FileCategory::ArchivesCompressed,

        "pdf" | "md" | "markdown" | "txt" | "rst" | "doc" | "docx" | "rtf" | "odt" | "ppt"
        | "pptx" | "odp" | "key" | "pages" | "epub" | "tex" | "bib" | "org" | "adoc" | "log"
        | "man" | "srt" | "vtt" | "ass" => FileCategory::DocumentsText,

        "sqlite" | "sqlite3" | "db" | "duckdb" | "mdb" | "accdb" | "lmdb" | "sst" | "ldb"
        | "bdb" | "rdb" | "dump" | "bak" | "dbf" | "kdbx" | "ibd" | "frm" | "myd" | "myi" => {
            FileCategory::DatabasesBinary
        }

        "blend" | "fbx" | "obj" | "glb" | "gltf" | "usd" | "usda" | "usdc" | "usdz" | "stl"
        | "ply" | "dae" | "3ds" | "max" | "ma" | "mb" | "c4d" | "hip" | "abc" | "vdb" | "mtl"
        | "step" | "stp" | "iges" | "igs" | "dwg" | "dxf" | "splat" | "ksplat" | "spz" | "sog"
        | "b3dm" | "vrm" => FileCategory::Assets3d,

        "json" | "jsonl" | "ndjson" | "yaml" | "yml" | "toml" | "xml" | "plist" | "ini" | "cfg"
        | "conf" | "properties" | "hcl" | "tf" | "tfvars" | "graphql" | "gql" | "proto"
        | "avsc" | "sql" | "diff" | "patch" | "har" | "geojson" | "gpkg" | "shp" => {
            FileCategory::StructuredText
        }

        "rs" | "py" | "pyi" | "ipynb" | "js" | "mjs" | "cjs" | "jsx" | "ts" | "tsx" | "mts"
        | "cts" | "html" | "htm" | "css" | "scss" | "sass" | "less" | "vue" | "svelte"
        | "astro" | "go" | "c" | "h" | "cc" | "cpp" | "cxx" | "hpp" | "hh" | "java" | "kt"
        | "kts" | "scala" | "swift" | "m" | "mm" | "cs" | "fs" | "rb" | "php" | "pl" | "lua"
        | "r" | "jl" | "ex" | "exs" | "erl" | "hs" | "ml" | "mli" | "zig" | "nim" | "v"
        | "dart" | "sh" | "bash" | "zsh" | "fish" | "ps1" | "bat" | "cmd" | "cmake" | "mk"
        | "nix" | "wasm" | "wat" | "sol" | "move" | "cairo" => FileCategory::CodeWeb,

        _ => FileCategory::Other,
    }
}

/// Detect coarse public project/production ecosystem from standard public marker files only.
/// Strictly returns a closed allowlist string; repo names and custom folder names NEVER leave.
pub fn detect_ecosystem(root: &Path, has_ml_weights: bool, has_3d: bool, has_video: bool) -> &'static str {
    if root.join("remotion.config.ts").is_file()
        || root.join("remotion.config.mjs").is_file()
        || root.join("remotion.config.js").is_file()
    {
        return "remotion";
    }
    if (root.join("ComfyUI").is_dir() || root.join("custom_nodes").is_dir()) && has_ml_weights {
        return "comfyui";
    }
    if root.join("next.config.ts").is_file()
        || root.join("next.config.mjs").is_file()
        || root.join("next.config.js").is_file()
    {
        return "next_web";
    }
    if root.join("Cargo.toml").is_file() {
        return "rust_cargo";
    }
    if root.join("pyproject.toml").is_file() || root.join("requirements.txt").is_file() {
        return if has_ml_weights {
            "python_ml"
        } else {
            "python_code"
        };
    }
    if root.join("package.json").is_file() {
        return "js_ts_web";
    }
    if has_3d {
        return "blender_3d";
    }
    if has_video {
        return "media_video";
    }
    if root.join(".git").is_file() {
        return "git_worktree";
    }
    "general"
}

/// Round per-category byte counts into 5%-stepped shares (`5, 10, ..., 100`), omitting 0%.
pub fn round_category_shares_pct_5(
    bytes_by_cat: &BTreeMap<FileCategory, u64>,
) -> BTreeMap<FileCategory, u8> {
    let total: u64 = bytes_by_cat.values().copied().sum();
    let mut out = BTreeMap::new();
    if total == 0 {
        return out;
    }
    for (&cat, &b) in bytes_by_cat {
        let pct = (b as f64 / total as f64) * 100.0;
        let rounded = (((pct / 5.0).round() as i64) * 5).clamp(0, 100) as u8;
        if rounded > 0 {
            out.insert(cat, rounded);
        }
    }
    out
}

/// Unbiased stochastic 5%-step rounding for fleet telemetry so emerging small categories
/// (e.g. 2% `3d_assets`) stay coarse per ping yet sum accurately across fleets.
pub fn round_shares_stochastic_pct_5<K: Ord + Copy>(
    counts: &BTreeMap<K, u64>,
    seed: u64,
) -> BTreeMap<K, u8> {
    let total: u64 = counts.values().copied().sum();
    let mut out = BTreeMap::new();
    if total == 0 {
        return out;
    }
    let mut state = seed ^ 0x9E37_79B9_7F4A_7C15;
    let mut next_unit = || -> f64 {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        ((state >> 11) as f64) / ((1u64 << 53) as f64)
    };
    for (&k, &b) in counts {
        if b == 0 {
            continue;
        }
        let pct = (b as f64 / total as f64) * 100.0;
        let lo = (pct / 5.0).floor() * 5.0;
        let frac = (pct - lo) / 5.0;
        let val = if next_unit() < frac { lo + 5.0 } else { lo };
        let rounded = (val.round() as i64).clamp(0, 100) as u8;
        if rounded > 0 {
            out.insert(k, rounded);
        }
    }
    out
}

#[derive(Clone, Debug, Serialize)]
pub struct ProviderCostEstimate {
    pub provider: String,
    pub label: String,
    pub rate_usd_per_gb_month: f64,
    pub free_gb: f64,
    pub est_monthly_usd: f64,
    pub est_36mo_usd: f64,
    pub egress_note: String,
}

/// Compute monthly USD storage estimate consistently (including published free-tier allowances
/// for R2 and B2 when using default rates) so KPI cards and comparison rows always match.
pub fn estimate_provider_monthly_usd(provider: &str, rate_usd_per_gb: f64, est_remote_bytes: u64) -> f64 {
    let gb = est_remote_bytes as f64 / 1e9;
    let free_gb = match provider {
        "b2" if (rate_usd_per_gb - 0.006).abs() < 1e-9 => 10.0,
        "r2" if (rate_usd_per_gb - 0.015).abs() < 1e-9 => 10.0,
        _ => 0.0,
    };
    let billable = (gb - free_gb).max(0.0);
    ((billable * rate_usd_per_gb) * 10_000.0).round() / 10_000.0
}

/// Compute monthly and 36-month storage estimates across the 4 StorageBench core providers.
pub fn storagebench_4_provider_costs(est_remote_bytes: u64) -> Vec<ProviderCostEstimate> {
    let mk = |provider: &str, label: &str, rate: f64, free_gb: f64, egress_note: &str| {
        let mo = estimate_provider_monthly_usd(provider, rate, est_remote_bytes);
        let y3 = ((mo * 36.0) * 100.0).round() / 100.0;
        ProviderCostEstimate {
            provider: provider.to_string(),
            label: label.to_string(),
            rate_usd_per_gb_month: rate,
            free_gb,
            est_monthly_usd: mo,
            est_36mo_usd: y3,
            egress_note: egress_note.to_string(),
        }
    };
    vec![
        mk(
            "b2",
            "Backblaze B2",
            0.006,
            10.0,
            "10 GB free; free egress up to 3x stored/mo, then $0.01/GB",
        ),
        mk("r2", "Cloudflare R2", 0.015, 10.0, "10 GB free; $0 egress"),
        mk(
            "aws_s3",
            "AWS S3 Standard",
            0.023,
            0.0,
            "$0.09/GB egress after 100 GB free",
        ),
        mk(
            "self_hosted",
            "Self-Hosted S3 / Local",
            0.0,
            0.0,
            "$0 cloud bill (hardware/hosting external)",
        ),
    ]
}

#[derive(Clone, Debug, Serialize)]
pub struct CategoryBreakdown {
    pub category: FileCategory,
    pub local_files: u64,
    pub local_logical_bytes: u64,
    pub local_private_bytes: u64,
    pub offloaded_files: u64,
    pub offloaded_bytes: u64,
    pub total_files: u64,
    pub total_logical_bytes: u64,
    pub byte_share_pct: f64,
    pub byte_share_pct_5: u8,
}

#[derive(Clone, Debug, Serialize)]
pub struct AgeBreakdown {
    pub bucket: AgeBucket,
    pub files: u64,
    pub bytes: u64,
    pub byte_share_pct: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct ExtBreakdown {
    pub ext: String,
    pub files: u64,
    pub bytes: u64,
    pub byte_share_pct: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct SizeBreakdown {
    pub bucket: SizeBucket,
    pub files: u64,
    pub bytes: u64,
    pub byte_share_pct: f64,
    pub file_share_pct: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct SkippedDrive {
    pub drive: String,
    pub config_path: String,
    pub reason: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct AllInsightsReport {
    pub overall: InsightsReport,
    pub drives: Vec<InsightsReport>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped_drives: Vec<SkippedDrive>,
    pub elapsed_ms: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct InsightsReport {
    pub drive: String,
    pub provider: String,
    pub ecosystem: String,
    pub git_present: bool,
    pub local_files: u64,
    pub local_private_bytes: u64,
    pub local_physical_bytes: u64,
    pub local_logical_bytes: u64,
    pub offloaded_files: u64,
    pub offloaded_bytes: u64,
    pub total_tracked_files: u64,
    pub total_tracked_logical_bytes: u64,
    pub hot_cap_bytes: u64,
    pub hot_over_cap: bool,
    pub clone_shared_files: u64,
    pub clone_savings_bytes: u64,
    pub clone_savings_ratio: f64,
    pub packed_entries: u64,
    pub unique_pack_objects: u64,
    pub standalone_remote_objects: u64,
    pub total_remote_objects: u64,
    pub pack_object_reduction: f64,
    pub overall_object_reduction: f64,
    pub indexed_remote_bytes: u64,
    pub est_remote_bytes: u64,
    pub est_monthly_storage_usd: f64,
    pub est_monthly_r2_usd: f64,
    pub provider_comparison: Vec<ProviderCostEstimate>,
    pub traffic: TrafficSummary,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub growth_30d_ratio: Option<f64>,
    pub categories: Vec<CategoryBreakdown>,
    pub age_buckets: Vec<AgeBreakdown>,
    pub size_buckets: Vec<SizeBreakdown>,
    pub top_extensions: Vec<ExtBreakdown>,
    pub elapsed_ms: f64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub unreadable_paths: u64,
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

#[derive(Default)]
struct CatAcc {
    local_files: u64,
    local_logical: u64,
    local_private: u64,
    offloaded_files: u64,
    offloaded_bytes: u64,
}

pub fn run_insights(root: &Path, cfg: &SwapConfig) -> Result<InsightsReport> {
    let t0 = Instant::now();
    let _read_lock = acquire_read_lock(root, cfg);
    let scan = scan_drive(root, cfg, true, true, 0)?;
    let ignore_set = build_globset(&cfg.scan.ignore_stub_globs)?;
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64();

    let mut acc: BTreeMap<FileCategory, CatAcc> = BTreeMap::new();
    let mut age_acc: BTreeMap<AgeBucket, (u64, u64)> = BTreeMap::new();
    let mut size_acc: BTreeMap<SizeBucket, (u64, u64)> = BTreeMap::new();
    let mut ext_acc: BTreeMap<&'static str, (u64, u64)> = BTreeMap::new();
    let mut local_paths: HashSet<&str> = HashSet::with_capacity(scan.files.len());

    for f in &scan.files {
        local_paths.insert(f.rel_path.as_str());
        let cat = classify_path(&f.rel_path);
        let e = acc.entry(cat).or_default();
        e.local_files += 1;
        e.local_logical = e.local_logical.saturating_add(f.logical_bytes);
        e.local_private = e.local_private.saturating_add(f.private_bytes);

        let ab = AgeBucket::from_age_secs(now_secs - f.mtime_secs as f64);
        let ae = age_acc.entry(ab).or_insert((0, 0));
        ae.0 += 1;
        ae.1 = ae.1.saturating_add(f.logical_bytes);

        let sb = SizeBucket::from_bytes(f.logical_bytes);
        let se = size_acc.entry(sb).or_insert((0, 0));
        se.0 += 1;
        se.1 = se.1.saturating_add(f.logical_bytes);

        let ex = classify_allowlisted_ext(&f.rel_path);
        let ee = ext_acc.entry(ex).or_insert((0, 0));
        ee.0 += 1;
        ee.1 = ee.1.saturating_add(f.logical_bytes);
    }

    let mut offloaded_files = 0u64;
    let mut offloaded_bytes = 0u64;
    let mut packed_entries = 0u64;
    let mut total_remote_entries = 0u64;
    let mut pack_keys: HashSet<String> = HashSet::new();
    let mut standalone_keys: HashSet<String> = HashSet::new();
    let mut seen_remote_paths: HashSet<String> = HashSet::new();

    for st in &scan.stubs {
        if ignore_set.is_match(&st.rel_path) || ignore_set.is_match(&st.target_rel) {
            continue;
        }
        let Some(ref s) = st.stub else {
            continue;
        };
        if ignore_set.is_match(&s.path) {
            continue;
        }
        seen_remote_paths.insert(s.path.clone());
        total_remote_entries += 1;
        if s.encoding == "pack" {
            packed_entries += 1;
            pack_keys.insert(s.key.clone());
        } else {
            standalone_keys.insert(s.key.clone());
        }
        if !local_paths.contains(s.path.as_str()) {
            offloaded_files += 1;
            offloaded_bytes = offloaded_bytes.saturating_add(s.bytes);
            let cat = classify_path(&s.path);
            let e = acc.entry(cat).or_default();
            e.offloaded_files += 1;
            e.offloaded_bytes = e.offloaded_bytes.saturating_add(s.bytes);

            let mtime_s = s
                .mtime_ns
                .map(|ns| (ns as f64) / 1e9)
                .unwrap_or(now_secs - 31.0 * 86_400.0);
            let ab = AgeBucket::from_age_secs(now_secs - mtime_s);
            let ae = age_acc.entry(ab).or_insert((0, 0));
            ae.0 += 1;
            ae.1 = ae.1.saturating_add(s.bytes);

            let sb = SizeBucket::from_bytes(s.bytes);
            let se = size_acc.entry(sb).or_insert((0, 0));
            se.0 += 1;
            se.1 = se.1.saturating_add(s.bytes);

            let ex = classify_allowlisted_ext(&s.path);
            let ee = ext_acc.entry(ex).or_insert((0, 0));
            ee.0 += 1;
            ee.1 = ee.1.saturating_add(s.bytes);
        }
    }

    let mut indexed_remote_bytes = 0u64;
    let mut growth_30d_ratio = None;
    let mut traffic = TrafficSummary::default();
    let provider_sb = cfg.storagebench_provider_name().to_string();
    let provider_tel = cfg.telemetry_provider_name().to_string();
    if let Some(db) = StateDb::open_readonly_if_exists(&cfg.state_dir_path(root))? {
        traffic = db.traffic_summary(now_secs as u64).unwrap_or_default();
        if db.remote_matches_backend(&cfg.backend_identity_key(root)) {
            let (_, ib) = db.remote_summary()?;
            indexed_remote_bytes = ib;
            let _ = db.for_each_remote_shape(|rel_opt, key, _bytes, enc| {
                let rel = rel_opt.unwrap_or(key);
                if seen_remote_paths.contains(rel) || ignore_set.is_match(rel) {
                    return;
                }
                seen_remote_paths.insert(rel.to_string());
                total_remote_entries += 1;
                if enc == "pack" {
                    packed_entries += 1;
                    pack_keys.insert(key.to_string());
                } else {
                    standalone_keys.insert(key.to_string());
                }
            });
        }
        let day_30 = (Utc::now() - Duration::days(30))
            .format("%Y-%m-%d")
            .to_string();
        if let Ok(Some(prev)) = db.rollup_on_or_before(&day_30) {
            let prev_total = prev.local_bytes.saturating_add(prev.offloaded_bytes);
            let cur_total = scan.total_logical_bytes.saturating_add(offloaded_bytes);
            if prev_total > 0 {
                growth_30d_ratio = Some(((cur_total as f64 / prev_total as f64) * 100.0).round() / 100.0);
            }
        }
    }

    let total_tracked_files = scan.total_files.saturating_add(offloaded_files);
    let total_tracked_logical_bytes = scan.total_logical_bytes.saturating_add(offloaded_bytes);

    let bytes_by_cat: BTreeMap<FileCategory, u64> = acc
        .iter()
        .map(|(&c, v)| (c, v.local_logical.saturating_add(v.offloaded_bytes)))
        .collect();
    let rounded_shares = round_category_shares_pct_5(&bytes_by_cat);

    let has_ml = bytes_by_cat.get(&FileCategory::MlWeights).copied().unwrap_or(0) > 0;
    let bytes_3d = bytes_by_cat.get(&FileCategory::Assets3d).copied().unwrap_or(0);
    let bytes_vid = bytes_by_cat.get(&FileCategory::Video).copied().unwrap_or(0);
    let has_3d = bytes_3d > 0 && bytes_3d >= bytes_vid;
    let has_vid = bytes_vid > 0;
    let ecosystem = detect_ecosystem(root, has_ml, has_3d, has_vid).to_string();
    let git_present = root.join(".git").exists();

    // Persist compact daily rollup row if state DB already exists (read-only drives untouched).
    if StateDb::exists_in(&cfg.state_dir_path(root)) {
        if let Ok(db_rw) = StateDb::open(&cfg.state_dir_path(root)) {
            let cats_json = serde_json::to_string(&rounded_shares).unwrap_or_else(|_| "{}".into());
            let _ = db_rw.upsert_daily_rollup(&DailyRollup {
                day: Utc::now().format("%Y-%m-%d").to_string(),
                tracked_files: total_tracked_files,
                local_bytes: scan.total_logical_bytes,
                offloaded_bytes,
                categories_json: cats_json,
                provider: provider_tel,
            });
        }
    }

    let mut categories: Vec<CategoryBreakdown> = acc
        .into_iter()
        .map(|(cat, v)| {
            let total_files = v.local_files.saturating_add(v.offloaded_files);
            let total_logical = v.local_logical.saturating_add(v.offloaded_bytes);
            let share_pct = if total_tracked_logical_bytes > 0 {
                (total_logical as f64 / total_tracked_logical_bytes as f64) * 100.0
            } else {
                0.0
            };
            CategoryBreakdown {
                category: cat,
                local_files: v.local_files,
                local_logical_bytes: v.local_logical,
                local_private_bytes: v.local_private,
                offloaded_files: v.offloaded_files,
                offloaded_bytes: v.offloaded_bytes,
                total_files,
                total_logical_bytes: total_logical,
                byte_share_pct: (share_pct * 100.0).round() / 100.0,
                byte_share_pct_5: rounded_shares.get(&cat).copied().unwrap_or(0),
            }
        })
        .collect();
    categories.sort_by(|a, b| {
        b.total_logical_bytes
            .cmp(&a.total_logical_bytes)
            .then_with(|| a.category.cmp(&b.category))
    });

    let age_buckets: Vec<AgeBreakdown> = AgeBucket::ALL
        .iter()
        .map(|&bucket| {
            let (files, bytes) = age_acc.get(&bucket).copied().unwrap_or((0, 0));
            let share = if total_tracked_logical_bytes > 0 {
                ((bytes as f64 / total_tracked_logical_bytes as f64) * 10_000.0).round() / 100.0
            } else {
                0.0
            };
            AgeBreakdown {
                bucket,
                files,
                bytes,
                byte_share_pct: share,
            }
        })
        .collect();

    let size_buckets: Vec<SizeBreakdown> = SizeBucket::ALL
        .iter()
        .map(|&bucket| {
            let (files, bytes) = size_acc.get(&bucket).copied().unwrap_or((0, 0));
            let share = if total_tracked_logical_bytes > 0 {
                ((bytes as f64 / total_tracked_logical_bytes as f64) * 10_000.0).round() / 100.0
            } else {
                0.0
            };
            let file_share = if total_tracked_files > 0 {
                ((files as f64 / total_tracked_files as f64) * 10_000.0).round() / 100.0
            } else {
                0.0
            };
            SizeBreakdown {
                bucket,
                files,
                bytes,
                byte_share_pct: share,
                file_share_pct: file_share,
            }
        })
        .collect();

    let mut top_extensions: Vec<ExtBreakdown> = ext_acc
        .into_iter()
        .map(|(ext, (files, bytes))| {
            let share = if total_tracked_logical_bytes > 0 {
                ((bytes as f64 / total_tracked_logical_bytes as f64) * 10_000.0).round() / 100.0
            } else {
                0.0
            };
            ExtBreakdown {
                ext: ext.to_string(),
                files,
                bytes,
                byte_share_pct: share,
            }
        })
        .collect();
    top_extensions.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.ext.cmp(&b.ext)));
    top_extensions.truncate(12);

    // Conservative APFS/reflink clone savings accounting:
    // Shared extents have >=2 references, so unique on-disk footprint is bounded below by
    // `total_private_bytes + shared_bytes / 2` (prevents tiny uncloned files from inflating ratios to 250x+).
    let shared_bytes = scan
        .total_physical_bytes
        .saturating_sub(scan.total_private_bytes);
    let est_unique_physical_bytes = scan.total_private_bytes.saturating_add(shared_bytes / 2);
    let clone_savings_bytes = scan
        .total_physical_bytes
        .saturating_sub(est_unique_physical_bytes);
    let clone_savings_ratio = if est_unique_physical_bytes > 0 && scan.total_physical_bytes > 0 {
        let r = (scan.total_physical_bytes as f64 / est_unique_physical_bytes as f64).max(1.0);
        (r * 100.0).round() / 100.0
    } else {
        1.0
    };

    let unique_pack_objects = pack_keys.len() as u64;
    let standalone_remote_objects = standalone_keys.len() as u64;
    let total_remote_objects = unique_pack_objects.saturating_add(standalone_remote_objects);
    let pack_object_reduction = if unique_pack_objects > 0 {
        ((packed_entries as f64 / unique_pack_objects as f64) * 100.0).round() / 100.0
    } else {
        1.0
    };
    let overall_object_reduction = if total_remote_objects > 0 {
        ((total_remote_entries as f64 / total_remote_objects as f64) * 100.0).round() / 100.0
    } else {
        1.0
    };

    let est_remote_bytes = indexed_remote_bytes.max(offloaded_bytes);
    let est_monthly_storage_usd = estimate_provider_monthly_usd(
        &provider_sb,
        cfg.effective_storage_usd_per_gb_month(),
        est_remote_bytes,
    );
    let est_monthly_r2_usd = estimate_provider_monthly_usd("r2", 0.015, est_remote_bytes);
    let provider_comparison = storagebench_4_provider_costs(est_remote_bytes);
    let hot_cap_bytes = cfg.budget.hot_cap_bytes.as_u64();
    let hot_over_cap = cfg.budget.enabled && scan.total_private_bytes > hot_cap_bytes;

    Ok(InsightsReport {
        drive: cfg.drive.name.clone(),
        provider: provider_sb,
        ecosystem,
        git_present,
        local_files: scan.total_files,
        local_private_bytes: scan.total_private_bytes,
        local_physical_bytes: scan.total_physical_bytes,
        local_logical_bytes: scan.total_logical_bytes,
        offloaded_files,
        offloaded_bytes,
        total_tracked_files,
        total_tracked_logical_bytes,
        hot_cap_bytes,
        hot_over_cap,
        clone_shared_files: scan.clone_shared_files,
        clone_savings_bytes,
        clone_savings_ratio,
        packed_entries,
        unique_pack_objects,
        standalone_remote_objects,
        total_remote_objects,
        pack_object_reduction,
        overall_object_reduction,
        indexed_remote_bytes,
        est_remote_bytes,
        est_monthly_storage_usd,
        est_monthly_r2_usd,
        provider_comparison,
        traffic,
        growth_30d_ratio,
        categories,
        age_buckets,
        size_buckets,
        top_extensions,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
        unreadable_paths: scan.excluded.unreadable,
    })
}

/// Combine per-drive insights reports into a fleet-wide overall report plus per-project views.
pub fn aggregate_insights(
    drives: Vec<InsightsReport>,
    skipped_drives: Vec<SkippedDrive>,
    elapsed_ms: f64,
) -> AllInsightsReport {
    let mut local_files = 0u64;
    let mut local_private_bytes = 0u64;
    let mut local_physical_bytes = 0u64;
    let mut local_logical_bytes = 0u64;
    let mut offloaded_files = 0u64;
    let mut offloaded_bytes = 0u64;
    let mut hot_cap_bytes = 0u64;
    let mut hot_over_cap = false;
    let mut clone_shared_files = 0u64;
    let mut clone_savings_bytes = 0u64;
    let mut packed_entries = 0u64;
    let mut unique_pack_objects = 0u64;
    let mut standalone_remote_objects = 0u64;
    let mut indexed_remote_bytes = 0u64;
    let mut est_remote_bytes = 0u64;
    let mut est_monthly_storage_usd = 0.0f64;
    let mut unreadable_paths = 0u64;
    let mut traffic = TrafficSummary::default();
    let mut providers: HashSet<String> = HashSet::new();

    let mut cat_acc: BTreeMap<FileCategory, CatAcc> = BTreeMap::new();
    let mut age_acc: BTreeMap<AgeBucket, (u64, u64)> = BTreeMap::new();
    let mut size_acc: BTreeMap<SizeBucket, (u64, u64)> = BTreeMap::new();
    let mut ext_acc: BTreeMap<String, (u64, u64)> = BTreeMap::new();

    for d in &drives {
        providers.insert(d.provider.clone());
        local_files = local_files.saturating_add(d.local_files);
        local_private_bytes = local_private_bytes.saturating_add(d.local_private_bytes);
        local_physical_bytes = local_physical_bytes.saturating_add(d.local_physical_bytes);
        local_logical_bytes = local_logical_bytes.saturating_add(d.local_logical_bytes);
        offloaded_files = offloaded_files.saturating_add(d.offloaded_files);
        offloaded_bytes = offloaded_bytes.saturating_add(d.offloaded_bytes);
        hot_cap_bytes = hot_cap_bytes.saturating_add(d.hot_cap_bytes);
        hot_over_cap |= d.hot_over_cap;
        clone_shared_files = clone_shared_files.saturating_add(d.clone_shared_files);
        clone_savings_bytes = clone_savings_bytes.saturating_add(d.clone_savings_bytes);
        packed_entries = packed_entries.saturating_add(d.packed_entries);
        unique_pack_objects = unique_pack_objects.saturating_add(d.unique_pack_objects);
        standalone_remote_objects =
            standalone_remote_objects.saturating_add(d.standalone_remote_objects);
        indexed_remote_bytes = indexed_remote_bytes.saturating_add(d.indexed_remote_bytes);
        est_remote_bytes = est_remote_bytes.saturating_add(d.est_remote_bytes);
        est_monthly_storage_usd += d.est_monthly_storage_usd;
        unreadable_paths = unreadable_paths.saturating_add(d.unreadable_paths);
        traffic.uploaded_bytes_7d = traffic
            .uploaded_bytes_7d
            .saturating_add(d.traffic.uploaded_bytes_7d);
        traffic.downloaded_bytes_7d = traffic
            .downloaded_bytes_7d
            .saturating_add(d.traffic.downloaded_bytes_7d);
        traffic.uploaded_bytes_30d = traffic
            .uploaded_bytes_30d
            .saturating_add(d.traffic.uploaded_bytes_30d);
        traffic.downloaded_bytes_30d = traffic
            .downloaded_bytes_30d
            .saturating_add(d.traffic.downloaded_bytes_30d);
        traffic.put_ops_30d = traffic.put_ops_30d.saturating_add(d.traffic.put_ops_30d);
        traffic.get_ops_30d = traffic.get_ops_30d.saturating_add(d.traffic.get_ops_30d);

        for c in &d.categories {
            let e = cat_acc.entry(c.category).or_default();
            e.local_files = e.local_files.saturating_add(c.local_files);
            e.local_logical = e.local_logical.saturating_add(c.local_logical_bytes);
            e.local_private = e.local_private.saturating_add(c.local_private_bytes);
            e.offloaded_files = e.offloaded_files.saturating_add(c.offloaded_files);
            e.offloaded_bytes = e.offloaded_bytes.saturating_add(c.offloaded_bytes);
        }
        for a in &d.age_buckets {
            let e = age_acc.entry(a.bucket).or_insert((0, 0));
            e.0 = e.0.saturating_add(a.files);
            e.1 = e.1.saturating_add(a.bytes);
        }
        for s in &d.size_buckets {
            let e = size_acc.entry(s.bucket).or_insert((0, 0));
            e.0 = e.0.saturating_add(s.files);
            e.1 = e.1.saturating_add(s.bytes);
        }
        for ex in &d.top_extensions {
            let e = ext_acc.entry(ex.ext.clone()).or_insert((0, 0));
            e.0 = e.0.saturating_add(ex.files);
            e.1 = e.1.saturating_add(ex.bytes);
        }
    }

    let total_tracked_files = local_files.saturating_add(offloaded_files);
    let total_tracked_logical_bytes = local_logical_bytes.saturating_add(offloaded_bytes);
    let bytes_by_cat: BTreeMap<FileCategory, u64> = cat_acc
        .iter()
        .map(|(&c, v)| (c, v.local_logical.saturating_add(v.offloaded_bytes)))
        .collect();
    let rounded_shares = round_category_shares_pct_5(&bytes_by_cat);

    let mut categories: Vec<CategoryBreakdown> = cat_acc
        .into_iter()
        .map(|(cat, v)| {
            let tf = v.local_files.saturating_add(v.offloaded_files);
            let tl = v.local_logical.saturating_add(v.offloaded_bytes);
            let share_pct = if total_tracked_logical_bytes > 0 {
                (tl as f64 / total_tracked_logical_bytes as f64) * 100.0
            } else {
                0.0
            };
            CategoryBreakdown {
                category: cat,
                local_files: v.local_files,
                local_logical_bytes: v.local_logical,
                local_private_bytes: v.local_private,
                offloaded_files: v.offloaded_files,
                offloaded_bytes: v.offloaded_bytes,
                total_files: tf,
                total_logical_bytes: tl,
                byte_share_pct: (share_pct * 100.0).round() / 100.0,
                byte_share_pct_5: rounded_shares.get(&cat).copied().unwrap_or(0),
            }
        })
        .collect();
    categories.sort_by(|a, b| {
        b.total_logical_bytes
            .cmp(&a.total_logical_bytes)
            .then_with(|| a.category.cmp(&b.category))
    });

    let age_buckets: Vec<AgeBreakdown> = AgeBucket::ALL
        .iter()
        .map(|&bucket| {
            let (files, bytes) = age_acc.get(&bucket).copied().unwrap_or((0, 0));
            let share = if total_tracked_logical_bytes > 0 {
                ((bytes as f64 / total_tracked_logical_bytes as f64) * 10_000.0).round() / 100.0
            } else {
                0.0
            };
            AgeBreakdown {
                bucket,
                files,
                bytes,
                byte_share_pct: share,
            }
        })
        .collect();

    let size_buckets: Vec<SizeBreakdown> = SizeBucket::ALL
        .iter()
        .map(|&bucket| {
            let (files, bytes) = size_acc.get(&bucket).copied().unwrap_or((0, 0));
            let byte_share = if total_tracked_logical_bytes > 0 {
                ((bytes as f64 / total_tracked_logical_bytes as f64) * 10_000.0).round() / 100.0
            } else {
                0.0
            };
            let file_share = if total_tracked_files > 0 {
                ((files as f64 / total_tracked_files as f64) * 10_000.0).round() / 100.0
            } else {
                0.0
            };
            SizeBreakdown {
                bucket,
                files,
                bytes,
                byte_share_pct: byte_share,
                file_share_pct: file_share,
            }
        })
        .collect();

    let mut top_extensions: Vec<ExtBreakdown> = ext_acc
        .into_iter()
        .map(|(ext, (files, bytes))| {
            let share = if total_tracked_logical_bytes > 0 {
                ((bytes as f64 / total_tracked_logical_bytes as f64) * 10_000.0).round() / 100.0
            } else {
                0.0
            };
            ExtBreakdown {
                ext,
                files,
                bytes,
                byte_share_pct: share,
            }
        })
        .collect();
    top_extensions.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.ext.cmp(&b.ext)));
    top_extensions.truncate(12);

    let est_unique_phys = local_physical_bytes.saturating_sub(clone_savings_bytes);
    let clone_savings_ratio = if est_unique_phys > 0 && local_physical_bytes > 0 {
        let r = (local_physical_bytes as f64 / est_unique_phys as f64).max(1.0);
        (r * 100.0).round() / 100.0
    } else {
        1.0
    };
    let total_remote_objects = unique_pack_objects.saturating_add(standalone_remote_objects);
    let pack_object_reduction = if unique_pack_objects > 0 {
        ((packed_entries as f64 / unique_pack_objects as f64) * 100.0).round() / 100.0
    } else {
        1.0
    };
    let total_remote_entries = packed_entries.saturating_add(standalone_remote_objects);
    let overall_object_reduction = if total_remote_objects > 0 {
        ((total_remote_entries as f64 / total_remote_objects as f64) * 100.0).round() / 100.0
    } else {
        1.0
    };
    let provider_label = if providers.len() == 1 {
        providers.into_iter().next().unwrap_or_else(|| "multi".into())
    } else if providers.is_empty() {
        "none".into()
    } else {
        "multi".into()
    };
    let est_monthly_r2_usd = estimate_provider_monthly_usd("r2", 0.015, est_remote_bytes);
    let provider_comparison = storagebench_4_provider_costs(est_remote_bytes);

    let overall = InsightsReport {
        drive: format!("All Projects ({})", drives.len()),
        provider: provider_label,
        ecosystem: "fleet".to_string(),
        git_present: drives.iter().any(|d| d.git_present),
        local_files,
        local_private_bytes,
        local_physical_bytes,
        local_logical_bytes,
        offloaded_files,
        offloaded_bytes,
        total_tracked_files,
        total_tracked_logical_bytes,
        hot_cap_bytes,
        hot_over_cap,
        clone_shared_files,
        clone_savings_bytes,
        clone_savings_ratio,
        packed_entries,
        unique_pack_objects,
        standalone_remote_objects,
        total_remote_objects,
        pack_object_reduction,
        overall_object_reduction,
        indexed_remote_bytes,
        est_remote_bytes,
        est_monthly_storage_usd,
        est_monthly_r2_usd,
        provider_comparison,
        traffic,
        growth_30d_ratio: None,
        categories,
        age_buckets,
        size_buckets,
        top_extensions,
        elapsed_ms,
        unreadable_paths,
    };

    AllInsightsReport {
        overall,
        drives,
        skipped_drives,
        elapsed_ms,
    }
}

/// Render a self-contained single-drive SwapDrive Insights HTML dashboard (zero CDN calls).
pub fn render_insights_html(r: &InsightsReport) -> String {
    render_dashboard_html(r, &[], &[])
}

/// Render a self-contained multi-project SwapDrive Insights HTML dashboard with live project switcher.
pub fn render_all_insights_html(all: &AllInsightsReport) -> String {
    render_dashboard_html(&all.overall, &all.drives, &all.skipped_drives)
}

fn render_dashboard_html(
    overall: &InsightsReport,
    drives: &[InsightsReport],
    skipped: &[SkippedDrive],
) -> String {
    fn esc(s: &str) -> String {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
            .replace('\'', "&#x27;")
    }
    fn fmt_count(n: u64) -> String {
        let s = n.to_string();
        let mut out = String::with_capacity(s.len() + s.len() / 3);
        for (i, ch) in s.chars().rev().enumerate() {
            if i > 0 && i % 3 == 0 {
                out.push(',');
            }
            out.push(ch);
        }
        out.chars().rev().collect()
    }

    fn render_panel_body(
        r: &InsightsReport,
        fleet_html: &str,
    ) -> String {
        let ssd_saved = r.offloaded_bytes.saturating_add(r.clone_savings_bytes);
        let comp_total = r
            .local_private_bytes
            .saturating_add(r.clone_savings_bytes)
            .saturating_add(r.offloaded_bytes)
            .max(1) as f64;
        let pct_hot = (r.local_private_bytes as f64 / comp_total) * 100.0;
        let pct_clone = (r.clone_savings_bytes as f64 / comp_total) * 100.0;
        let pct_cold = (r.offloaded_bytes as f64 / comp_total) * 100.0;

        let cap_banner = if r.hot_over_cap {
            format!(
                "<div class=\"status warn\">Hot SSD ({}) exceeds hot cap ({}). Run <code>swapdrive auto --push-cold --execute</code> to offload eligible cold files.</div>",
                ByteSize::format_binary(r.local_private_bytes),
                ByteSize::format_binary(r.hot_cap_bytes),
            )
        } else if r.hot_cap_bytes > 0 {
            format!(
                "<div class=\"status ok\">Hot SSD within budget ({} / {}).</div>",
                ByteSize::format_binary(r.local_private_bytes),
                ByteSize::format_binary(r.hot_cap_bytes),
            )
        } else {
            "<div class=\"status ok\">Local-only snapshot across configured projects (zero network calls).</div>".to_string()
        };

        let mut cat_rows = String::new();
        for c in &r.categories {
            let w = c.byte_share_pct.clamp(0.0, 100.0);
            let tot = c.total_logical_bytes.max(1) as f64;
            let off_w = ((c.offloaded_bytes as f64 / tot) * w).clamp(0.0, w);
            let loc_w = (w - off_w).max(0.0);
            cat_rows.push_str(&format!(
                "<tr><td><code>{}</code></td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td>\
                 <td><div class=\"bar\"><span class=\"seg-hot\" style=\"width:{loc_w:.1}%\"></span><span class=\"seg-cold\" style=\"width:{off_w:.1}%\"></span></div>\
                 <span class=\"num pct\">{w:.1}%</span></td></tr>\n",
                esc(c.category.as_str()),
                fmt_count(c.total_files),
                ByteSize::format_binary(c.local_private_bytes),
                ByteSize::format_binary(c.offloaded_bytes),
            ));
        }

        let mut ext_rows = String::new();
        for e in &r.top_extensions {
            let w = e.byte_share_pct.clamp(0.0, 100.0);
            let label = if e.ext == "other" {
                "other".to_string()
            } else {
                format!(".{}", e.ext)
            };
            ext_rows.push_str(&format!(
                "<tr><td><code>{}</code></td><td class=\"num\">{}</td><td class=\"num\">{}</td>\
                 <td><div class=\"bar\"><span class=\"seg-hot\" style=\"width:{w:.1}%\"></span></div>\
                 <span class=\"num pct\">{w:.1}%</span></td></tr>\n",
                esc(&label),
                fmt_count(e.files),
                ByteSize::format_binary(e.bytes),
            ));
        }

        let mut age_rows = String::new();
        for a in &r.age_buckets {
            let w = a.byte_share_pct.clamp(0.0, 100.0);
            age_rows.push_str(&format!(
                "<tr><td><code>{}</code></td><td class=\"num\">{}</td><td class=\"num\">{}</td>\
                 <td><div class=\"bar\"><span class=\"seg-clone\" style=\"width:{w:.1}%\"></span></div>\
                 <span class=\"num pct\">{w:.1}%</span></td></tr>\n",
                esc(a.bucket.as_str()),
                fmt_count(a.files),
                ByteSize::format_binary(a.bytes),
            ));
        }

        let mut size_rows = String::new();
        for s in &r.size_buckets {
            let wb = s.byte_share_pct.clamp(0.0, 100.0);
            let wf = s.file_share_pct.clamp(0.0, 100.0);
            size_rows.push_str(&format!(
                "<tr><td><code>{}</code></td><td class=\"num\">{}</td><td class=\"num\">{}</td>\
                 <td><div class=\"dual-bars\">\
                   <div class=\"bar-line\"><div class=\"bar\"><span class=\"seg-files\" style=\"width:{wf:.1}%\"></span></div><span class=\"num pct\">{wf:.1}% files</span></div>\
                   <div class=\"bar-line\"><div class=\"bar\"><span class=\"seg-hot\" style=\"width:{wb:.1}%\"></span></div><span class=\"num pct\">{wb:.1}% bytes</span></div>\
                 </div></td></tr>\n",
                esc(s.bucket.as_str()),
                fmt_count(s.files),
                ByteSize::format_binary(s.bytes),
            ));
        }

        let mut prov_rows = String::new();
        for p in &r.provider_comparison {
            let active_tag = if p.provider == r.provider {
                " <span class=\"pill\">active</span>"
            } else {
                ""
            };
            prov_rows.push_str(&format!(
                "<tr><td>{}{}</td><td class=\"num\">${:.3}/GB-mo</td><td class=\"num\">${:.4}/mo</td><td class=\"num\">${:.2}</td><td class=\"wrap-cell\">{}</td></tr>\n",
                esc(&p.label),
                active_tag,
                p.rate_usd_per_gb_month,
                p.est_monthly_usd,
                p.est_36mo_usd,
                esc(&p.egress_note),
            ));
        }

        format!(
            r##"  <div class="scope-sub">Scope: <strong>{drive}</strong> &middot; Provider <code>{provider}</code> &middot; {files} tracked files &middot; {total} total logical</div>
  {cap_banner}
  <section class="footprint" aria-label="Storage footprint summary">
    <div>
      <div class="hero-saved-label">Local SSD space saved (offloaded + APFS clones)</div>
      <div class="hero-saved">{ssd_saved}</div>
      <div class="hero-sub">{hot} hot private on SSD &middot; {clones} saved by APFS clones ({clone_ratio:.2}x) &middot; {cold} offloaded</div>
      <div class="stack-bar" aria-label="Storage composition">
        <span class="seg-hot" style="width:{pct_hot:.2}%"></span>
        <span class="seg-clone" style="width:{pct_clone:.2}%"></span>
        <span class="seg-cold" style="width:{pct_cold:.2}%"></span>
      </div>
      <div class="legend">
        <span class="legend-item"><span class="swatch seg-hot"></span>Hot private {pct_hot:.1}%</span>
        <span class="legend-item"><span class="swatch seg-clone"></span>APFS clones {pct_clone:.1}%</span>
        <span class="legend-item"><span class="swatch seg-cold"></span>Offloaded {pct_cold:.1}%</span>
      </div>
    </div>
    <div class="ledger">
      <div class="ledger-row">
        <span class="ledger-key">Traffic out / in (30d)</span>
        <span class="ledger-val">{out30} / {in30}<span class="ledger-note">7d: {out7} out &middot; {in7} in ({ops30} ops)</span></span>
      </div>
      <div class="ledger-row">
        <span class="ledger-key">Pack object reduction</span>
        <span class="ledger-val">{pack:.1}x<span class="ledger-note">{packed_entries} entries in {unique_packs} packs</span></span>
      </div>
      <div class="ledger-row">
        <span class="ledger-key">Estimated monthly storage</span>
        <span class="ledger-val">${mo_usd:.4}/mo<span class="ledger-note">active provider: {provider}</span></span>
      </div>
    </div>
  </section>
  {fleet_html}
  <div class="section-head">
    <h2>File Size Distribution</h2>
    <div class="legend">
      <span class="legend-item"><span class="swatch seg-files"></span>Share of files</span>
      <span class="legend-item"><span class="swatch seg-hot"></span>Share of bytes</span>
    </div>
  </div>
  <div class="table-wrap">
    <table>
      <thead><tr><th>Size Band</th><th class="num">Files</th><th class="num">Bytes</th><th>Files vs Bytes Split</th></tr></thead>
      <tbody>{size_rows}</tbody>
    </table>
  </div>
  <div class="section-head">
    <h2>12-Category Breakdown</h2>
    <div class="legend">
      <span class="legend-item"><span class="swatch seg-hot"></span>Local</span>
      <span class="legend-item"><span class="swatch seg-cold"></span>Offloaded</span>
    </div>
  </div>
  <div class="table-wrap">
    <table>
      <thead><tr><th>Category</th><th class="num">Files</th><th class="num">Local Private</th><th class="num">Offloaded</th><th>Byte Share</th></tr></thead>
      <tbody>{cat_rows}</tbody>
    </table>
  </div>
  <div class="two">
    <div>
      <h2>Top Public Extensions</h2>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Ext</th><th class="num">Files</th><th class="num">Bytes</th><th>Byte Share</th></tr></thead>
          <tbody>{ext_rows}</tbody>
        </table>
      </div>
    </div>
    <div>
      <h2>File Age Distribution</h2>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Age</th><th class="num">Files</th><th class="num">Bytes</th><th>Byte Share</th></tr></thead>
          <tbody>{age_rows}</tbody>
        </table>
      </div>
    </div>
  </div>
  <h2>StorageBench 4-Provider Cost Comparison</h2>
  <div class="table-wrap">
    <table>
      <thead><tr><th>Provider</th><th class="num">Storage Rate</th><th class="num">Est. Monthly</th><th class="num">Est. 36-Month</th><th>Egress Terms</th></tr></thead>
      <tbody>{prov_rows}</tbody>
    </table>
  </div>"##,
            drive = esc(&r.drive),
            provider = esc(&r.provider),
            files = fmt_count(r.total_tracked_files),
            total = ByteSize::format_binary(r.total_tracked_logical_bytes),
            cap_banner = cap_banner,
            ssd_saved = ByteSize::format_binary(ssd_saved),
            hot = ByteSize::format_binary(r.local_private_bytes),
            clones = ByteSize::format_binary(r.clone_savings_bytes),
            clone_ratio = r.clone_savings_ratio,
            cold = ByteSize::format_binary(r.offloaded_bytes),
            pct_hot = pct_hot,
            pct_clone = pct_clone,
            pct_cold = pct_cold,
            out30 = ByteSize::format_binary(r.traffic.uploaded_bytes_30d),
            in30 = ByteSize::format_binary(r.traffic.downloaded_bytes_30d),
            out7 = ByteSize::format_binary(r.traffic.uploaded_bytes_7d),
            in7 = ByteSize::format_binary(r.traffic.downloaded_bytes_7d),
            ops30 = fmt_count(r.traffic.put_ops_30d.saturating_add(r.traffic.get_ops_30d)),
            pack = r.pack_object_reduction,
            packed_entries = fmt_count(r.packed_entries),
            unique_packs = fmt_count(r.unique_pack_objects),
            mo_usd = r.est_monthly_storage_usd,
            fleet_html = fleet_html,
            size_rows = size_rows,
            cat_rows = cat_rows,
            ext_rows = ext_rows,
            age_rows = age_rows,
            prov_rows = prov_rows,
        )
    }

    let mut radio_css = String::new();
    let mut radio_inputs = String::new();
    let mut tab_labels = String::new();
    let mut panels_html = String::new();

    if drives.is_empty() {
        panels_html.push_str("<div class=\"panel panel-always\">");
        panels_html.push_str(&render_panel_body(overall, ""));
        panels_html.push_str("</div>");
    } else {
        radio_inputs.push_str(
            "<input class=\"scope-radio\" type=\"radio\" name=\"sd-scope\" id=\"sd-tab-all\" checked>\n",
        );
        tab_labels.push_str(
            "<label class=\"tab\" for=\"sd-tab-all\">All Projects<span class=\"tab-meta\">fleet</span></label>\n",
        );
        radio_css.push_str(
            "#sd-tab-all:checked ~ .tabs label[for=\"sd-tab-all\"] { background: var(--accent-soft); border-color: var(--accent-border); color: var(--ink); }\n\
             #sd-tab-all:checked ~ .tabs label[for=\"sd-tab-all\"] .tab-meta { color: var(--accent-text); }\n\
             #sd-tab-all:checked ~ .panels > .panel-all { display: block; }\n",
        );

        let mut fleet_rows = String::new();
        for (idx, d) in drives.iter().enumerate() {
            let saved = d.offloaded_bytes.saturating_add(d.clone_savings_bytes);
            let tot = d
                .local_private_bytes
                .saturating_add(d.clone_savings_bytes)
                .saturating_add(d.offloaded_bytes)
                .max(1) as f64;
            let ph = (d.local_private_bytes as f64 / tot) * 100.0;
            let pc = (d.clone_savings_bytes as f64 / tot) * 100.0;
            let po = (d.offloaded_bytes as f64 / tot) * 100.0;

            radio_inputs.push_str(&format!(
                "<input class=\"scope-radio\" type=\"radio\" name=\"sd-scope\" id=\"sd-tab-{idx}\">\n"
            ));
            tab_labels.push_str(&format!(
                "<label class=\"tab\" for=\"sd-tab-{idx}\">{}<span class=\"tab-meta\">{}</span></label>\n",
                esc(&d.drive),
                ByteSize::format_binary(d.total_tracked_logical_bytes),
            ));
            radio_css.push_str(&format!(
                "#sd-tab-{idx}:checked ~ .tabs label[for=\"sd-tab-{idx}\"] {{ background: var(--accent-soft); border-color: var(--accent-border); color: var(--ink); }}\n\
                 #sd-tab-{idx}:checked ~ .tabs label[for=\"sd-tab-{idx}\"] .tab-meta {{ color: var(--accent-text); }}\n\
                 #sd-tab-{idx}:checked ~ .panels > .panel-{idx} {{ display: block; }}\n"
            ));
            fleet_rows.push_str(&format!(
                "<tr class=\"fleet-row\">\
                 <td><label class=\"row-link\" for=\"sd-tab-{idx}\"><strong>{}</strong> <span class=\"tag\">{}</span></label></td>\
                 <td class=\"num ok-val\">{}</td>\
                 <td class=\"num\">{}</td>\
                 <td class=\"num\">{}</td>\
                 <td class=\"num\">{}</td>\
                 <td class=\"num hide-sm\">{} / {}</td>\
                 <td class=\"num\">{}</td>\
                 <td><div class=\"mini-stack\" title=\"Hot {ph:.0}% / Clones {pc:.0}% / Offloaded {po:.0}%\">\
                   <span class=\"seg-hot\" style=\"width:{ph:.1}%\"></span>\
                   <span class=\"seg-clone\" style=\"width:{pc:.1}%\"></span>\
                   <span class=\"seg-cold\" style=\"width:{po:.1}%\"></span>\
                 </div></td></tr>\n",
                esc(&d.drive),
                esc(&d.provider),
                ByteSize::format_binary(saved),
                ByteSize::format_binary(d.local_private_bytes),
                ByteSize::format_binary(d.clone_savings_bytes),
                ByteSize::format_binary(d.offloaded_bytes),
                ByteSize::format_binary(d.traffic.uploaded_bytes_30d),
                ByteSize::format_binary(d.traffic.downloaded_bytes_30d),
                fmt_count(d.total_tracked_files),
            ));
        }

        let mut skipped_note = String::new();
        if !skipped.is_empty() {
            let names: Vec<String> = skipped
                .iter()
                .map(|s| format!("{} ({})", esc(&s.drive), esc(&s.reason)))
                .collect();
            skipped_note = format!(
                "<p class=\"skipped\">Skipped drives: {}</p>",
                names.join(", ")
            );
        }

        let fleet_html = format!(
            "<section>\
             <h2>Projects on this machine</h2>\
             <div class=\"table-wrap\"><table class=\"fleet-table\">\
             <thead><tr><th>Project</th><th class=\"num\">SSD Saved</th><th class=\"num\">Hot</th><th class=\"num\">Clones</th><th class=\"num\">Offloaded</th><th class=\"num hide-sm\">30d Out / In</th><th class=\"num\">Files</th><th>Mix</th></tr></thead>\
             <tbody>{fleet_rows}</tbody></table></div>{skipped_note}</section>"
        );

        panels_html.push_str("<div class=\"panel panel-all\">");
        panels_html.push_str(&render_panel_body(overall, &fleet_html));
        panels_html.push_str("</div>\n");
        for (idx, d) in drives.iter().enumerate() {
            panels_html.push_str(&format!("<div class=\"panel panel-{idx}\">"));
            panels_html.push_str(&render_panel_body(d, ""));
            panels_html.push_str("</div>\n");
        }
    }

    let tabs_block = if tab_labels.is_empty() {
        String::new()
    } else {
        format!("<nav class=\"tabs\" aria-label=\"Project scope\">\n{tab_labels}</nav>")
    };

    format!(
        r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="theme-color" content="#090A0D">
<title>SwapDrive Insights: {drive}</title>
<style>
  :root {{
    --bg: #090A0D;
    --surface: #10131A;
    --surface-elevated: #151923;
    --surface-code: #0D1016;
    --border: rgba(236, 241, 250, 0.10);
    --border-strong: rgba(236, 241, 250, 0.20);
    --ink: #F4F6FA;
    --ink-secondary: #A4B0C2;
    --ink-muted: #7F8CA0;
    --accent: #FF6220;
    --accent-text: #FF8C4E;
    --accent-soft: rgba(255, 98, 32, 0.14);
    --accent-border: rgba(255, 98, 32, 0.44);
    --green: #69E09E;
    --teal: #4ECDC4;
    --blue: #5DA9FF;
    --font-display: "Archivo", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    --font-body: "IBM Plex Sans", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    --font-mono: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  }}
  * {{ box-sizing: border-box; }}
  ::selection {{ background: var(--accent); color: #090A0D; }}
  html {{ scrollbar-color: rgba(236, 241, 250, 0.22) var(--bg); color-scheme: dark; }}
  body {{
    margin: 0;
    padding: 36px 24px 64px;
    font-family: var(--font-body);
    background: var(--bg);
    color: var(--ink);
    line-height: 1.5;
    -webkit-font-smoothing: antialiased;
  }}
  .wrap {{ max-width: 1180px; margin: 0 auto; }}
  header {{
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
    padding-bottom: 18px;
    border-bottom: 1px solid var(--border);
    margin-bottom: 20px;
  }}
  .brand {{ display: flex; align-items: center; gap: 14px; }}
  .brand svg {{ width: 34px; height: 34px; flex-shrink: 0; }}
  h1 {{
    font-family: var(--font-display);
    font-size: 26px;
    font-weight: 700;
    letter-spacing: -0.025em;
    margin: 0;
    line-height: 1.15;
  }}
  .meta {{
    font-family: var(--font-mono);
    font-size: 12px;
    color: var(--ink-secondary);
    font-variant-numeric: tabular-nums;
  }}
  .scope-radio {{ position: absolute; opacity: 0; pointer-events: none; }}
  .tabs {{
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    margin-bottom: 18px;
  }}
  .tab {{
    background: var(--surface);
    color: var(--ink-secondary);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 8px 13px;
    font-family: var(--font-body);
    font-size: 13px;
    font-weight: 500;
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    gap: 8px;
    user-select: none;
    transition: border-color 140ms ease, color 140ms ease, background-color 140ms ease;
  }}
  .tab:hover {{ border-color: var(--border-strong); color: var(--ink); }}
  .tab-meta {{
    font-family: var(--font-mono);
    font-size: 11px;
    color: var(--ink-muted);
    font-variant-numeric: tabular-nums;
  }}
  .panels > .panel {{ display: none; }}
  .panels > .panel-always {{ display: block; }}
  {radio_css}
  .scope-sub {{
    font-size: 13px;
    color: var(--ink-secondary);
    margin-bottom: 14px;
    font-variant-numeric: tabular-nums;
  }}
  .status {{
    padding: 11px 15px;
    border-radius: 8px;
    margin-bottom: 22px;
    font-size: 13px;
  }}
  .status.ok {{
    background: rgba(105, 224, 158, 0.08);
    border: 1px solid rgba(105, 224, 158, 0.30);
    color: var(--green);
  }}
  .status.warn {{
    background: var(--accent-soft);
    border: 1px solid var(--accent-border);
    color: var(--accent-text);
  }}
  .footprint {{
    display: grid;
    grid-template-columns: minmax(300px, 1.35fr) minmax(280px, 1fr);
    gap: 24px;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 24px 26px;
    margin-bottom: 28px;
  }}
  @media (max-width: 820px) {{ .footprint {{ grid-template-columns: 1fr; }} }}
  .hero-saved-label {{ font-size: 13px; color: var(--ink-secondary); margin-bottom: 6px; }}
  .hero-saved {{
    font-family: var(--font-display);
    font-size: 46px;
    font-weight: 700;
    letter-spacing: -0.03em;
    line-height: 1.02;
    color: var(--green);
    font-variant-numeric: tabular-nums;
    margin-bottom: 10px;
  }}
  .hero-sub {{
    font-size: 13px;
    color: var(--ink-secondary);
    margin-bottom: 18px;
    font-variant-numeric: tabular-nums;
  }}
  .stack-bar {{
    display: flex;
    height: 12px;
    width: 100%;
    background: var(--surface-code);
    border: 1px solid var(--border);
    border-radius: 6px;
    overflow: hidden;
    margin-bottom: 12px;
  }}
  .mini-stack {{
    display: flex;
    height: 8px;
    width: 112px;
    background: var(--surface-code);
    border: 1px solid var(--border);
    border-radius: 4px;
    overflow: hidden;
  }}
  .seg-hot {{ background: var(--accent); height: 100%; display: block; }}
  .seg-clone {{ background: var(--teal); height: 100%; display: block; }}
  .seg-cold {{ background: var(--green); height: 100%; display: block; }}
  .seg-files {{ background: var(--blue); height: 100%; display: block; }}
  .legend {{
    display: flex;
    flex-wrap: wrap;
    gap: 14px 20px;
    font-size: 12px;
    color: var(--ink-secondary);
    font-variant-numeric: tabular-nums;
  }}
  .legend-item {{ display: inline-flex; align-items: center; gap: 7px; }}
  .swatch {{ width: 9px; height: 9px; border-radius: 2px; display: inline-block; }}
  .ledger {{
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    border-left: 1px solid var(--border);
    padding-left: 24px;
  }}
  @media (max-width: 820px) {{
    .ledger {{ border-left: none; border-top: 1px solid var(--border); padding-left: 0; padding-top: 18px; }}
  }}
  .ledger-row {{
    display: flex;
    justify-content: space-between;
    align-items: baseline;
    gap: 12px;
    padding: 10px 0;
    border-bottom: 1px solid var(--border);
  }}
  .ledger-row:first-child {{ padding-top: 0; }}
  .ledger-row:last-child {{ border-bottom: none; padding-bottom: 0; }}
  .ledger-key {{ font-size: 13px; color: var(--ink-secondary); }}
  .ledger-val {{
    font-family: var(--font-mono);
    font-size: 14px;
    font-weight: 600;
    color: var(--ink);
    font-variant-numeric: tabular-nums;
    text-align: right;
  }}
  .ledger-note {{
    display: block;
    font-family: var(--font-mono);
    font-size: 11px;
    font-weight: 400;
    color: var(--ink-muted);
  }}
  h2 {{
    font-family: var(--font-display);
    font-size: 16px;
    font-weight: 600;
    letter-spacing: -0.01em;
    color: var(--ink);
    margin: 32px 0 12px;
  }}
  .section-head {{
    display: flex;
    flex-wrap: wrap;
    align-items: baseline;
    justify-content: space-between;
    gap: 12px;
    margin: 32px 0 12px;
  }}
  .section-head h2 {{ margin: 0; }}
  .table-wrap {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    overflow-x: auto;
  }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 10px 14px; border-bottom: 1px solid var(--border); white-space: nowrap; }}
  td.wrap-cell {{ white-space: normal; min-width: 150px; line-height: 1.35; }}
  @media (max-width: 820px) {{
    body {{ padding: 20px 14px 40px; }}
    th, td {{ padding: 8px 9px; font-size: 12px; }}
    .bar {{ width: 84px; margin-right: 6px; }}
    .mini-stack {{ width: 64px; }}
    .hide-sm {{ display: none; }}
  }}
  th {{
    color: var(--ink-muted);
    font-weight: 600;
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    background: var(--surface-elevated);
  }}
  tr:last-child td {{ border-bottom: none; }}
  .fleet-row:hover {{ background: rgba(255, 98, 32, 0.07); }}
  .row-link {{ cursor: pointer; display: inline-flex; align-items: center; color: var(--ink); }}
  .row-link:hover strong {{ color: var(--accent-text); }}
  .num {{ font-family: var(--font-mono); font-variant-numeric: tabular-nums; text-align: right; }}
  .ok-val {{ color: var(--green); font-weight: 600; }}
  .bar {{
    display: inline-flex;
    width: 130px;
    height: 8px;
    background: var(--surface-code);
    border: 1px solid var(--border);
    border-radius: 4px;
    vertical-align: middle;
    margin-right: 9px;
    overflow: hidden;
  }}
  .pct {{ display: inline-block; min-width: 48px; text-align: right; color: var(--ink-secondary); font-size: 12px; }}
  .dual-bars {{ display: flex; flex-direction: column; gap: 5px; }}
  .bar-line {{ display: flex; align-items: center; }}
  .bar-line .pct {{ min-width: 84px; text-align: left; }}
  .pill, .tag {{
    display: inline-block;
    font-family: var(--font-mono);
    font-size: 11px;
    padding: 1px 7px;
    border-radius: 999px;
    margin-left: 6px;
  }}
  .pill {{ background: var(--accent-soft); border: 1px solid var(--accent-border); color: var(--accent-text); }}
  .tag {{ background: var(--surface-code); border: 1px solid var(--border); color: var(--ink-secondary); }}
  code {{
    font-family: var(--font-mono);
    font-size: 12px;
    background: var(--surface-code);
    padding: 2px 6px;
    border-radius: 4px;
    color: var(--ink);
  }}
  .two {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(440px, 1fr)); gap: 18px; }}
  @media (max-width: 520px) {{ .two {{ grid-template-columns: 1fr; }} }}
  .skipped {{ margin-top: 8px; font-size: 12px; color: var(--ink-muted); }}
  footer {{
    margin-top: 34px;
    color: var(--ink-muted);
    font-size: 12px;
    border-top: 1px solid var(--border);
    padding-top: 14px;
    display: flex;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 8px;
  }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">
      <svg viewBox="0 0 64 64" fill="none" aria-label="SwapDrive">
        <defs><linearGradient id="sdg" x1="0" y1="0" x2="64" y2="64" gradientUnits="userSpaceOnUse"><stop offset="0%" stop-color="#FF4B0A"/><stop offset="55%" stop-color="#FF6820"/><stop offset="100%" stop-color="#FF8F45"/></linearGradient></defs>
        <polygon points="32,3 58,18 58,46 32,61 6,46 6,18" fill="url(#sdg)"/>
        <path d="M24 44V22M24 22L17 29M24 22L31 29M40 20V42M40 42L33 35M40 42L47 35" stroke="#FFF" stroke-width="4.5" stroke-linecap="round" stroke-linejoin="round"/>
      </svg>
      <div>
        <h1>SwapDrive Insights: {drive}</h1>
        <div class="meta">100% local scan &middot; zero JavaScript &middot; zero network calls</div>
      </div>
    </div>
    <div class="meta">{files} tracked files &middot; {total} logical</div>
  </header>
  {radio_inputs}
  {tabs_block}
  <div class="panels">
{panels_html}
  </div>
  <footer>
    <span>Generated locally by SwapDrive. Zero paths, filenames, scripts, or credentials leave this machine.</span>
    <span>Compare object stores at StorageBench</span>
  </footer>
</div>
</body>
</html>
"##,
        drive = esc(&overall.drive),
        files = fmt_count(overall.total_tracked_files),
        total = ByteSize::format_binary(overall.total_tracked_logical_bytes),
        radio_css = radio_css,
        radio_inputs = radio_inputs,
        tabs_block = tabs_block,
        panels_html = panels_html,
    )
}

/// O(1)-RAM streaming SQLite summary for background telemetry (never loads full index vectors into RAM).
#[derive(Clone, Debug, Default)]
pub struct QuickDbStats {
    pub tracked_files: u64,
    pub local_bytes: u64,
    pub remote_bytes: u64,
    pub pack_reduction: Option<f64>,
    pub git_present: bool,
    pub max_depth_bucket: &'static str,
    pub category_shares_pct_5: BTreeMap<FileCategory, u8>,
    pub top_ext_shares_pct_5: BTreeMap<String, u8>,
    pub age_shares_pct_5: BTreeMap<AgeBucket, u8>,
    pub size_shares_pct_5: BTreeMap<SizeBucket, u8>,
    pub size_file_shares_pct_5: BTreeMap<SizeBucket, u8>,
    pub growth_30d_ratio: Option<f64>,
    pub provider_switched_from: Option<String>,
    pub transfers_24h: Option<TransferSummary>,
}

fn bucket_depth(max_depth: usize) -> &'static str {
    match max_depth {
        0..=2 => "1-2",
        3..=5 => "3-5",
        6..=10 => "6-10",
        _ => "11+",
    }
}

pub fn quick_stats_from_db(root: &Path, cfg: &SwapConfig, rng_seed: u64) -> Option<QuickDbStats> {
    let db = StateDb::open_readonly_if_exists(&cfg.state_dir_path(root)).ok()??;
    let (_, remote_bytes) = if db.remote_matches_backend(&cfg.backend_identity_key(root)) {
        db.remote_summary().ok().unwrap_or((0, 0))
    } else {
        (0, 0)
    };
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64();

    let mut bytes_by_cat: BTreeMap<FileCategory, u64> = BTreeMap::new();
    let mut bytes_by_ext: BTreeMap<&'static str, u64> = BTreeMap::new();
    let mut bytes_by_age: BTreeMap<AgeBucket, u64> = BTreeMap::new();
    let mut bytes_by_size: BTreeMap<SizeBucket, u64> = BTreeMap::new();
    let mut files_by_size: BTreeMap<SizeBucket, u64> = BTreeMap::new();
    let mut local_bytes = 0u64;
    let mut local_files = 0u64;
    let mut max_depth = 0usize;

    // Stream hash_index with O(1) memory footprint (safe on 2 GiB VMs with 1M+ files).
    // Exclude already-evicted entries (stub present, local file gone) from `local_bytes`.
    let suffix = &cfg.drive.stub_suffix;
    let mut hash_rows_seen = 0u64;
    let mut tracked_from_hash = 0u64;
    let mut evicted_seen_bytes = 0u64;
    let _ = db.for_each_hash_shape(|rel, sz, mtime_ns| {
        hash_rows_seen += 1;
        tracked_from_hash += 1;
        // Check local vs evicted for drives up to 50k rows (avoids excess stat syscalls on 1M+ trees).
        let is_evicted = if hash_rows_seen <= 50_000 {
            let abs = root.join(rel);
            !abs.is_file() && crate::stub::stub_path_for(&abs, suffix).is_file()
        } else {
            false
        };
        if is_evicted {
            evicted_seen_bytes = evicted_seen_bytes.saturating_add(sz);
        } else {
            local_files += 1;
            local_bytes = local_bytes.saturating_add(sz);
        }
        let depth = rel.bytes().filter(|&b| b == b'/').count() + 1;
        if depth > max_depth {
            max_depth = depth;
        }
        *bytes_by_cat.entry(classify_path(rel)).or_insert(0) += sz;
        *bytes_by_ext
            .entry(classify_allowlisted_ext(rel))
            .or_insert(0) += sz;
        let age = now_secs - (mtime_ns as f64 / 1e9);
        *bytes_by_age
            .entry(AgeBucket::from_age_secs(age))
            .or_insert(0) += sz;
        let sb = SizeBucket::from_bytes(sz);
        *bytes_by_size.entry(sb).or_insert(0) += sz;
        *files_by_size.entry(sb).or_insert(0) += 1;
    });

    // O(1)-RAM SQLite COUNT(DISTINCT object_key) instead of loading pack keys into a HashSet.
    let (packed_entries, unique_packs) = db.pack_reduction_summary().ok().unwrap_or((0, 0));
    let mut remote_only_files = 0u64;
    if tracked_from_hash == 0 {
        let _ = db.for_each_remote_shape(|rel_opt, _key, sz, _enc| {
            if let Some(rel) = rel_opt {
                remote_only_files += 1;
                let depth = rel.bytes().filter(|&b| b == b'/').count() + 1;
                if depth > max_depth {
                    max_depth = depth;
                }
                *bytes_by_cat.entry(classify_path(rel)).or_insert(0) += sz;
                *bytes_by_ext
                    .entry(classify_allowlisted_ext(rel))
                    .or_insert(0) += sz;
                let sb = SizeBucket::from_bytes(sz);
                *bytes_by_size.entry(sb).or_insert(0) += sz;
                *files_by_size.entry(sb).or_insert(0) += 1;
            }
        });
    }

    let tracked_files = tracked_from_hash.max(remote_only_files);
    let effective_remote_bytes = remote_bytes.max(evicted_seen_bytes);
    let pack_reduction = if unique_packs > 0 {
        Some(packed_entries as f64 / unique_packs as f64)
    } else {
        None
    };

    let git_present = root.join(".git").exists();

    let category_shares_pct_5 = round_shares_stochastic_pct_5(&bytes_by_cat, rng_seed);
    let ext_rounded = round_shares_stochastic_pct_5(&bytes_by_ext, rng_seed.wrapping_add(17));
    let mut ext_vec: Vec<(String, u8)> = ext_rounded
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
    ext_vec.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    ext_vec.truncate(8);
    let top_ext_shares_pct_5: BTreeMap<String, u8> = ext_vec.into_iter().collect();
    let age_shares_pct_5 = round_shares_stochastic_pct_5(&bytes_by_age, rng_seed.wrapping_add(31));
    let size_shares_pct_5 = round_shares_stochastic_pct_5(&bytes_by_size, rng_seed.wrapping_add(47));
    let size_file_shares_pct_5 =
        round_shares_stochastic_pct_5(&files_by_size, rng_seed.wrapping_add(59));

    let cur_provider = cfg.telemetry_provider_name();
    let day_30 = (Utc::now() - Duration::days(30))
        .format("%Y-%m-%d")
        .to_string();
    let mut growth_30d_ratio = None;
    let mut provider_switched_from = None;
    let prev_rollup = match db.rollup_on_or_before(&day_30) {
        Ok(Some(r)) => Some(r),
        _ => db.earliest_rollup().ok().flatten(),
    };
    if let Some(prev) = prev_rollup {
        let prev_total = prev.local_bytes.saturating_add(prev.offloaded_bytes);
        let cur_total = local_bytes.saturating_add(effective_remote_bytes);
        if prev_total > 0 {
            growth_30d_ratio = Some(cur_total as f64 / prev_total as f64);
        }
        if !prev.provider.is_empty() && prev.provider != cur_provider {
            provider_switched_from = Some(prev.provider);
        }
    }

    let since_24h = (now_secs as u64).saturating_sub(86_400);
    let transfers_24h = db.summarize_transfers_since(since_24h).ok().flatten();

    Some(QuickDbStats {
        tracked_files,
        local_bytes,
        remote_bytes: effective_remote_bytes,
        pack_reduction,
        git_present,
        max_depth_bucket: bucket_depth(max_depth),
        category_shares_pct_5,
        top_ext_shares_pct_5,
        age_shares_pct_5,
        size_shares_pct_5,
        size_file_shares_pct_5,
        growth_30d_ratio,
        provider_switched_from,
        transfers_24h,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_all_12_categories_and_maps_unknown_to_other() {
        assert_eq!(classify_path("renders/shot01.mp4"), FileCategory::Video);
        assert_eq!(classify_path("frames/0001.PNG"), FileCategory::Images);
        assert_eq!(classify_path("ckpt/model.safetensors"), FileCategory::MlWeights);
        assert_eq!(classify_path("data/train.parquet"), FileCategory::TabularData);
        assert_eq!(classify_path("sfx/boom.wav"), FileCategory::Audio);
        assert_eq!(classify_path("bundles/run.tar.zst"), FileCategory::ArchivesCompressed);
        assert_eq!(classify_path("docs/paper.pdf"), FileCategory::DocumentsText);
        assert_eq!(classify_path("db/cache.duckdb"), FileCategory::DatabasesBinary);
        assert_eq!(classify_path("scenes/hero.blend"), FileCategory::Assets3d);
        assert_eq!(classify_path("meta/manifest.jsonl"), FileCategory::StructuredText);
        assert_eq!(classify_path("src/main.rs"), FileCategory::CodeWeb);
        assert_eq!(classify_path("proprietary/secret.mycorp_ext_99"), FileCategory::Other);
        assert_eq!(classify_path("no_extension_file"), FileCategory::Other);
        assert_eq!(FileCategory::ALL.len(), 12);

        // Curated extension allowlist strictly collapses unknown extensions to "other"
        assert_eq!(classify_allowlisted_ext("renders/shot01.mp4"), "mp4");
        assert_eq!(classify_allowlisted_ext("weights/m.gguf"), "gguf");
        assert_eq!(classify_allowlisted_ext("scene/world.splat"), "splat");
        assert_eq!(classify_allowlisted_ext("bundles/pack.tar.zst"), "tar.zst");
        assert_eq!(classify_allowlisted_ext("secret.acme_deal_2026"), "other");
    }

    #[test]
    fn rounds_category_shares_to_multiples_of_5_and_omits_zero() {
        let mut map = BTreeMap::new();
        map.insert(FileCategory::Video, 553);
        map.insert(FileCategory::Images, 431);
        map.insert(FileCategory::Audio, 9);
        map.insert(FileCategory::Other, 7);
        let shares = round_category_shares_pct_5(&map);
        assert_eq!(shares.get(&FileCategory::Video), Some(&55));
        assert_eq!(shares.get(&FileCategory::Images), Some(&45));
        assert!(!shares.contains_key(&FileCategory::Audio));
        assert!(!shares.contains_key(&FileCategory::Other));
        for v in shares.values() {
            assert_eq!(v % 5, 0);
        }
    }

    #[test]
    fn age_and_size_buckets_and_4_provider_costs_match_storagebench() {
        assert_eq!(AgeBucket::from_age_secs(3600.0), AgeBucket::Lt24h);
        assert_eq!(AgeBucket::from_age_secs(3.0 * 86_400.0), AgeBucket::D1To7);
        assert_eq!(AgeBucket::from_age_secs(10.0 * 86_400.0), AgeBucket::D7To14);
        assert_eq!(AgeBucket::from_age_secs(20.0 * 86_400.0), AgeBucket::D14To30);
        assert_eq!(AgeBucket::from_age_secs(60.0 * 86_400.0), AgeBucket::D30Plus);

        let costs = storagebench_4_provider_costs(1_000_000_000_000); // 1 TB decimal
        assert_eq!(costs.len(), 4);
        assert_eq!(costs[0].provider, "b2");
        assert!((costs[0].est_monthly_usd - 5.94).abs() < 0.01); // 990 GB * $0.006
        assert_eq!(costs[1].provider, "r2");
        assert!((costs[1].est_monthly_usd - 14.85).abs() < 0.01); // 990 GB * $0.015
        assert_eq!(costs[2].provider, "aws_s3");
        assert!((costs[2].est_monthly_usd - 23.0).abs() < 0.01);
        assert_eq!(costs[3].provider, "self_hosted");
        assert_eq!(costs[3].est_monthly_usd, 0.0);
    }
}
