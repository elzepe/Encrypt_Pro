use tinyfiledialogs as tfd;

pub fn ask_for_password() -> String {
    tfd::password_box(
        "Verificación de Seguridad",
        "Introduce tu frase secreta:",
    ).unwrap_or_default()
}