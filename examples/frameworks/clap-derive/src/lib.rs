use proc_macro::TokenStream;
use quote::quote;
use syn::{Data, DeriveInput, Expr, Lit, Meta, parse_macro_input};

/// Derive `argstop_clap::ArgStopSubcommands` from a `clap::Subcommand` enum.
///
/// Supported attributes on each variant:
/// `#[argstop(effect = "read|write|delete|admin", reversible = "yes|partial|no", idempotent, confirm, static_net = "...", arg_net, handle = "...", env = "...")]`
#[proc_macro_derive(ArgStop, attributes(argstop))]
pub fn derive_argstop(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    let enum_ident = input.ident;

    let Data::Enum(data_enum) = input.data else {
        return syn::Error::new_spanned(
            enum_ident,
            "#[derive(ArgStop)] requires a clap::Subcommand enum",
        )
        .to_compile_error()
        .into();
    };

    let mut entries = Vec::new();
    for variant in data_enum.variants {
        let cmd_name = to_kebab_case(&variant.ident.to_string());
        let mut effect = None::<String>;
        let mut reversible = None::<String>;
        let mut idempotent = None::<bool>;
        let mut confirm = false;
        let mut static_nets = Vec::<String>::new();
        let mut arg_net = false;
        let mut handles = Vec::<String>::new();
        let mut envs = Vec::<String>::new();

        for attr in &variant.attrs {
            if !attr.path().is_ident("argstop") {
                continue;
            }
            let res = attr.parse_nested_meta(|meta| {
                if meta.path.is_ident("confirm") {
                    confirm = true;
                    return Ok(());
                }
                if meta.path.is_ident("arg_net") {
                    arg_net = true;
                    return Ok(());
                }
                if meta.path.is_ident("idempotent") {
                    if meta.input.peek(syn::Token![=]) {
                        let value: Expr = meta.value()?.parse()?;
                        if let Expr::Lit(expr_lit) = value
                            && let Lit::Bool(b) = expr_lit.lit
                        {
                            idempotent = Some(b.value);
                            return Ok(());
                        }
                        return Err(meta.error("expected boolean for idempotent"));
                    }
                    idempotent = Some(true);
                    return Ok(());
                }
                let val_expr: Expr = meta.value()?.parse()?;
                let Expr::Lit(expr_lit) = val_expr else {
                    return Err(meta.error("expected string literal"));
                };
                let Lit::Str(lit) = expr_lit.lit else {
                    return Err(meta.error("expected string literal"));
                };
                let s = lit.value();
                if meta.path.is_ident("effect") {
                    effect = Some(s);
                } else if meta.path.is_ident("reversible") {
                    reversible = Some(s);
                } else if meta.path.is_ident("static_net") || meta.path.is_ident("net") {
                    static_nets.push(s);
                } else if meta.path.is_ident("handle") {
                    handles.push(s);
                } else if meta.path.is_ident("env") {
                    envs.push(s);
                } else {
                    return Err(meta.error("unknown #[argstop(...)] key"));
                }
                Ok(())
            });
            if let Err(err) = res {
                return err.to_compile_error().into();
            }
        }

        let eff_expr = match effect.as_deref().unwrap_or("read") {
            "read" => quote!(::argstop_clap::Effect::Read),
            "write" => quote!(::argstop_clap::Effect::Write),
            "delete" => quote!(::argstop_clap::Effect::Delete),
            "admin" => quote!(::argstop_clap::Effect::Admin),
            other => {
                return syn::Error::new_spanned(
                    &variant.ident,
                    format!("invalid effect `{other}`"),
                )
                .to_compile_error()
                .into();
            }
        };

        let rev_expr = match reversible.as_deref().unwrap_or("yes") {
            "yes" => quote!(::argstop_clap::Reversibility::Yes),
            "partial" => quote!(::argstop_clap::Reversibility::Partial),
            "no" => quote!(::argstop_clap::Reversibility::No),
            other => {
                return syn::Error::new_spanned(
                    &variant.ident,
                    format!("invalid reversible `{other}`"),
                )
                .to_compile_error()
                .into();
            }
        };

        let mut builder = quote!(::argstop_clap::CommandContract::new(#eff_expr, #rev_expr));
        if let Some(idem) = idempotent {
            builder = quote!(#builder.idempotent(#idem));
        }
        if confirm {
            builder = quote!(#builder.requires_confirmation());
        }
        for net in static_nets {
            builder = quote!(#builder.static_net(#net));
        }
        if arg_net {
            builder = quote!(#builder.arg_net());
        }
        for h in handles {
            builder = quote!(#builder.credential_handle(#h));
        }
        for e in envs {
            builder = quote!(#builder.credential_env(#e));
        }

        entries.push(quote! {
            map.insert(#cmd_name.to_string(), #builder);
        });
    }

    let _unused: Option<Meta> = None;
    let expanded = quote! {
        impl ::argstop_clap::ArgStopSubcommands for #enum_ident {
            fn argstop_commands() -> ::std::collections::BTreeMap<String, ::argstop_clap::CommandContract> {
                let mut map = ::std::collections::BTreeMap::new();
                #(#entries)*
                map
            }
        }
    };
    expanded.into()
}

fn to_kebab_case(ident: &str) -> String {
    let mut out = String::new();
    for (idx, ch) in ident.chars().enumerate() {
        if ch.is_uppercase() {
            if idx > 0 {
                out.push('-');
            }
            out.extend(ch.to_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}
