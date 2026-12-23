//! The body lister of the Verus proof gate (scripts/ci/verus-gate.sh).
//!
//! Used as `RUSTC_WORKSPACE_WRAPPER` for an ordinary (non-Verus) `cargo
//! check` of the crate named in `BODY_LISTER_CRATE`. It compiles every
//! crate as rustc would and, for that crate, writes one tab-separated line
//! per HIR body owner (every fn, method, closure, const, static and
//! anonymous const body, derive and macro output included) to the file
//! `BODY_LISTER_OUT`:
//!
//!   name  kind  vir-path  root  span
//!
//! - name: `tcx.def_path_str`, untrimmed: the text Verus prints as
//!   `def-path` in `--output-json --time`.
//! - kind: the `DefKind`, as `{:?}`.
//! - vir-path: the `DefPath` encoded as Verus encodes it for VIR paths
//!   (`def_path_to_vir_path` in rust_verify at the pinned commit), without
//!   the crate; `-` when Verus would give the item no path.
//! - root: `def_path_str` of the typeck root (closures and inline consts
//!   are checked inside it).
//! - span: `def_span`, as rustc prints it in diagnostics.
//!
//! It must be built with the toolchain the check runs on (rustc_private).
#![feature(rustc_private)]

extern crate rustc_driver;
extern crate rustc_hir;
extern crate rustc_interface;
extern crate rustc_middle;

use rustc_hir::definitions::DefPathData;
use rustc_middle::ty::TyCtxt;
use rustc_middle::ty::print::with_no_trimmed_paths;
use std::fmt::Write as _;

struct Lister {
    out: String,
}

fn field(s: &str) -> String {
    s.replace(['\t', '\n', '\r'], " ")
}

fn vir_path(tcx: TyCtxt<'_>, def_id: rustc_hir::def_id::DefId) -> String {
    let mut segments = Vec::new();
    for d in tcx.def_path(def_id).data {
        let n = d.disambiguator;
        segments.push(match d.data {
            DefPathData::ValueNs(s) if n == 0 => s.to_string(),
            DefPathData::ValueNs(s) => format!("vdis%{n}%{s}"),
            DefPathData::TypeNs(s) if n == 0 => format!("t%{s}"),
            DefPathData::TypeNs(s) => format!("tdis%{n}%{s}"),
            DefPathData::Ctor if n == 0 => "ctor%".to_string(),
            DefPathData::Ctor => format!("ctor%{n}"),
            DefPathData::Impl => format!("impl&%{n}"),
            DefPathData::ForeignMod => format!("foreign_mod%{n}"),
            DefPathData::OpaqueTy => format!("opaque%{n}"),
            DefPathData::Closure => format!("closure%{n}"),
            DefPathData::AnonConst => format!("anon_const%{n}"),
            _ => return "-".to_string(),
        });
    }
    segments.join("::")
}

impl rustc_driver::Callbacks for Lister {
    fn after_analysis<'tcx>(
        &mut self,
        _compiler: &rustc_interface::interface::Compiler,
        tcx: TyCtxt<'tcx>,
    ) -> rustc_driver::Compilation {
        let sm = tcx.sess.source_map();
        let mut text = String::new();
        for local in tcx.hir_body_owners() {
            let def_id = local.to_def_id();
            let root = tcx.typeck_root_def_id(def_id);
            let (name, root_name) =
                with_no_trimmed_paths!((tcx.def_path_str(def_id), tcx.def_path_str(root)));
            writeln!(
                text,
                "{}\t{:?}\t{}\t{}\t{}",
                field(&name),
                tcx.def_kind(def_id),
                field(&vir_path(tcx, def_id)),
                field(&root_name),
                field(&sm.span_to_diagnostic_string(tcx.def_span(def_id))),
            )
            .unwrap();
        }
        if let Err(e) = std::fs::write(&self.out, text) {
            eprintln!("body-lister: cannot write {}: {e}", self.out);
            std::process::exit(1);
        }
        rustc_driver::Compilation::Continue
    }
}

struct Plain;
impl rustc_driver::Callbacks for Plain {}

fn main() {
    // Cargo runs the wrapper as `body-lister RUSTC ARGS...`; rustc_driver
    // takes RUSTC ARGS... as its argv.
    let args: Vec<String> = std::env::args().skip(1).collect();
    let target = std::env::var("BODY_LISTER_CRATE").unwrap_or_default();
    let listed = !target.is_empty()
        && args
            .windows(2)
            .any(|w| w[0] == "--crate-name" && w[1] == target);
    if listed {
        let out = std::env::var("BODY_LISTER_OUT").expect("BODY_LISTER_OUT is not set");
        rustc_driver::run_compiler(&args, &mut Lister { out });
    } else {
        rustc_driver::run_compiler(&args, &mut Plain);
    }
}
