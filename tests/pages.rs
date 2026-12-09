use std::path::PathBuf;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use stb_web::config::Config;
use stb_web::db::Db;
use stb_web::signer::{SystemClock, TestSigner};
use stb_web::web::licence_api::LicenceApi;
use stb_web::web::{AppState, Limits, router};
use tower::ServiceExt;

fn test_state() -> AppState {
    AppState {
        config: Arc::new(Config {
            bind: "127.0.0.1:0".parse().unwrap(),
            database_path: PathBuf::from(":memory:"),
            base_url: "https://example.test".to_string(),
            whatsapp_number: "6281234567890".to_string(),
            contact_email: "kontak@example.test".to_string(),
            signer_socket: PathBuf::from("/nonexistent/stb-signer.sock"),
            licence_public_key: [1; 32],
            releases_dir: PathBuf::from("/nonexistent/stb-web-releases"),
        }),
        db: Db::open_in_memory().unwrap(),
        licence: LicenceApi::new(
            Arc::new(TestSigner { seed: [7; 32] }),
            Arc::new(SystemClock),
        ),
        clock: Arc::new(SystemClock),
        limits: Arc::new(Limits::default()),
    }
}

/// Sends `GET uri` to the router and returns the status, the content type and the body.
async fn get(uri: &str) -> (StatusCode, String, String) {
    let response = router(test_state())
        .oneshot(Request::get(uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .map(|v| v.to_str().unwrap().to_string())
        .unwrap_or_default();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        content_type,
        String::from_utf8(body.to_vec()).unwrap(),
    )
}

#[tokio::test]
async fn home_has_headline_and_form() {
    let (status, content_type, body) = get("/").await;
    assert_eq!(status, StatusCode::OK);
    assert!(content_type.starts_with("text/html"), "{content_type}");
    assert!(body.contains("Siapa yang masih kasbon, berapa, sejak kapan. Langsung kelihatan."));
    assert!(body.contains(r#"action="/waitlist""#));
    assert!(body.contains(r#"name="whatsapp""#));
    assert!(body.contains(r#"name="website""#));
}

#[tokio::test]
async fn home_has_seo_tags() {
    let (_, _, body) = get("/").await;
    // The template engine may spell `&` as `&amp;` or `&#38;`; both read the same.
    let text = body.replace("&#38;", "&").replace("&amp;", "&");
    assert!(
        text.contains("<title>Aplikasi Kasir & Kasbon Toko Bangunan | SistemTokoBangunan</title>")
    );
    assert!(text.contains(r#"<meta property="og:url" content="https://example.test/">"#));
    assert!(text.contains(r#"<meta property="og:type" content="website">"#));
    assert!(text.contains(r#"<html lang="id">"#));
    assert!(body.contains(r#"<link rel="canonical" href="https://example.test/">"#));
}

#[tokio::test]
async fn home_keeps_utm_source() {
    let (_, _, body) = get("/?utm_source=instagram").await;
    assert!(
        body.contains(r#"name="source" value="instagram""#),
        "{body}"
    );
}

#[tokio::test]
async fn home_drops_unclean_utm_source() {
    let (status, _, body) = get("/?utm_source=%3Cscript%3E").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains(r#"name="source" value="""#), "{body}");
    assert!(!body.contains("<script>"));
}

#[tokio::test]
async fn home_ignores_unexpected_query() {
    let (status, _, body) = get("/?utm_source=a&utm_source=b&fbclid=xyz").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains(r#"action="/waitlist""#));
}

#[tokio::test]
async fn home_links_whatsapp_and_privacy() {
    let (_, _, body) = get("/").await;
    assert!(body.contains(r#"href="https://wa.me/6281234567890""#));
    assert!(body.contains("Tanya lewat WhatsApp"));
    assert!(body.contains(r#"href="/privasi""#));
    assert!(body.contains(r#"name="consent" value="true""#));
}

#[tokio::test]
async fn home_links_contact_email() {
    let (_, _, body) = get("/").await;
    assert!(
        body.contains(r#"<a href="mailto:kontak@example.test">kontak@example.test</a>"#),
        "{body}"
    );
}

#[tokio::test]
async fn home_has_no_script() {
    let (_, _, body) = get("/").await;
    assert!(!body.contains("<script"));
}

#[tokio::test]
async fn privacy_states_retention() {
    let (status, content_type, body) = get("/privasi").await;
    assert_eq!(status, StatusCode::OK);
    assert!(content_type.starts_with("text/html"), "{content_type}");
    assert!(body.contains("Kebijakan Privasi"));
    assert!(body.contains("12 bulan"));
    assert!(body.contains(r#"href="https://wa.me/6281234567890""#));
}

#[tokio::test]
async fn privacy_allows_deletion_request_by_email() {
    let (_, _, body) = get("/privasi").await;
    assert!(
        body.contains(r#"<a href="mailto:kontak@example.test">kontak@example.test</a>"#),
        "{body}"
    );
}

#[tokio::test]
async fn static_css_served() {
    let (status, content_type, _) = get("/static/site.css").await;
    assert_eq!(status, StatusCode::OK);
    assert!(content_type.starts_with("text/css"), "{content_type}");
}

#[tokio::test]
async fn unknown_path_is_404_page() {
    let (status, content_type, body) = get("/tidak-ada").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(content_type.starts_with("text/html"), "{content_type}");
    assert!(body.contains("<h1>Halaman tidak ditemukan</h1>"), "{body}");
    assert!(
        body.contains(r#"<a href="/">Kembali ke beranda</a>"#),
        "{body}"
    );
    assert!(
        body.contains(r#"<meta name="robots" content="noindex">"#),
        "{body}"
    );
    // Rendered through base.html.
    assert!(body.contains(r#"class="site-header""#), "{body}");
}

// ---- Policy pages and the footer (RFC-0008 §6, ADR-0127; plan 2 Task 6) ------------------------

mod common;

#[tokio::test]
async fn syarat_names_the_product_and_contacts() {
    let (status, content_type, body) = get("/syarat").await;
    assert_eq!(status, StatusCode::OK);
    assert!(content_type.starts_with("text/html"), "{content_type}");
    assert!(
        body.contains("<h1>Syarat &#38; Ketentuan</h1>")
            || body.contains("<h1>Syarat &amp; Ketentuan</h1>"),
        "{body}"
    );
    // The offerer is the product, reached through the site's own contacts (ADR-0127 §1).
    assert!(body.contains("dikelola oleh SistemTokoBangunan."), "{body}");
    assert!(
        body.contains(r#"href="https://wa.me/6281234567890""#),
        "{body}"
    );
    assert!(
        body.contains(r#"<a href="mailto:kontak@example.test">kontak@example.test</a>"#),
        "{body}"
    );
    // No other name: no company form and no street address.
    for other in ["PT ", "CV ", "Jl.", "Jalan "] {
        assert!(!body.contains(other), "{other}");
    }
    assert!(body.contains("dipakai 14 hari"), "{body}");
    assert!(body.contains("tidak di server kami"), "{body}");
    assert!(
        body.contains("Pembelian lisensi dan pengembalian dana diatur tersendiri"),
        "{body}"
    );
    assert!(
        body.contains(r#"<link rel="canonical" href="https://example.test/syarat">"#),
        "{body}"
    );
}

#[tokio::test]
async fn privasi_says_last_signup() {
    let (_, _, body) = get("/privasi").await;
    assert!(
        body.contains("Data disimpan 12 bulan sejak pendaftaran terakhir jika Anda tidak membeli."),
        "{body}"
    );
    assert!(body.contains("Coba Gratis"), "{body}");
    assert!(
        body.contains("Kami mencatat kapan Anda mengunduh aplikasi."),
        "{body}"
    );
    assert!(
        body.contains("menghubungi Anda lewat WhatsApp selama dan setelah masa coba"),
        "{body}"
    );
    assert!(
        body.contains(
            "Data yang dihapus juga hilang dari cadangan harian kami paling lambat 15 hari kemudian."
        ),
        "{body}"
    );
}

/// Both policy links, inside the site footer.
fn assert_footer(page: &str, body: &str) {
    let footer = body
        .find(r#"<footer class="site-footer">"#)
        .map(|start| &body[start..])
        .unwrap_or_else(|| panic!("{page}: no footer\n{body}"));
    assert!(
        footer.contains(r#"<a href="/syarat">Syarat &#38; Ketentuan</a>"#)
            || footer.contains(r#"<a href="/syarat">Syarat &amp; Ketentuan</a>"#),
        "{page}: {footer}"
    );
    assert!(
        footer.contains(r#"<a href="/privasi">Kebijakan Privasi</a>"#),
        "{page}: {footer}"
    );
}

#[tokio::test]
async fn every_public_page_has_the_footer_links() {
    use common::{T0, TestClock, db_with_owner, send, test_state};
    use stb_web::auth::session::sha256_hex;
    use stb_web::release;

    let db = db_with_owner();
    let dir = tempfile::tempdir().unwrap();
    let app = router(test_state(db.clone(), dir.path(), TestClock::new()));
    let pilot_code = {
        let mut conn = db.lock_blocking();
        let publik = release::insert(&conn, "1.0.0", "", 10, &"a".repeat(64), T0).unwrap();
        let pilot = release::insert(&conn, "1.0.1", "", 10, &"b".repeat(64), T0).unwrap();
        let code = release::new_pilot_code().unwrap();
        let tx = conn.transaction().unwrap();
        release::make_publik(&tx, publik, T0).unwrap();
        release::make_pilot(&tx, pilot, &sha256_hex(&code), T0).unwrap();
        tx.commit().unwrap();
        code
    };
    let token = "c".repeat(64);
    let pages: [(String, StatusCode); 9] = [
        ("/".into(), StatusCode::OK),
        ("/privasi".into(), StatusCode::OK),
        ("/syarat".into(), StatusCode::OK),
        ("/coba-gratis".into(), StatusCode::OK),
        (format!("/coba-gratis/pilot/{pilot_code}"), StatusCode::OK),
        (
            format!("/coba-gratis/terima-kasih?unduh={token}"),
            StatusCode::OK,
        ),
        ("/waitlist/terima-kasih".into(), StatusCode::OK),
        (format!("/unduh/{token}"), StatusCode::GONE),
        ("/tidak-ada".into(), StatusCode::NOT_FOUND),
    ];
    for (page, expected) in pages {
        let answer = send(&app, Request::get(&page).body(Body::empty()).unwrap()).await;
        assert_eq!(answer.status, expected, "{page}");
        assert_footer(&page, &answer.body);
    }
}
