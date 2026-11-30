use serde::{Deserialize, Serialize};
use tauri::{plugin::{Builder, TauriPlugin}, Manager, Runtime};

#[allow(dead_code)]
#[derive(Serialize)]
struct DataArgs { data: String }

#[allow(dead_code)]
#[derive(Deserialize)]
struct DataResp { data: String }

#[derive(Deserialize, Serialize, Clone, Default)]
#[serde(rename_all = "camelCase")]
pub struct DeviceInfo {
    #[serde(default)] pub keystore: bool,
    #[serde(default)] pub strongbox: bool,
    #[serde(default)] pub security_level: String,
    #[serde(default)] pub adb_enabled: bool,
    #[serde(default)] pub dev_options: bool,
    #[serde(default)] pub secure_lock: bool,
    #[serde(default)] pub sdk: i32,
    #[serde(default)] pub secure_flag: bool,
}

pub struct Bastion<R: Runtime> {
    #[cfg(target_os = "android")]
    handle: tauri::plugin::PluginHandle<R>,
    #[cfg(not(target_os = "android"))]
    _p: std::marker::PhantomData<fn() -> R>,
}

impl<R: Runtime> Bastion<R> {
    pub fn available(&self) -> bool { cfg!(target_os = "android") }

    /// Szyfruje (AES-256-GCM, klucz nieeksportowalny w Keystore/StrongBox). base64 in/out.
    #[allow(unused_variables)]
    pub fn wrap(&self, b64: String) -> Result<String, String> {
        #[cfg(target_os = "android")]
        { return self.handle.run_mobile_plugin::<DataResp>("wrap", DataArgs { data: b64 }).map(|r| r.data).map_err(|e| e.to_string()); }
        #[cfg(not(target_os = "android"))]
        { Err("unsupported".into()) }
    }

    #[allow(unused_variables)]
    pub fn unwrap(&self, b64: String) -> Result<String, String> {
        #[cfg(target_os = "android")]
        { return self.handle.run_mobile_plugin::<DataResp>("unwrap", DataArgs { data: b64 }).map(|r| r.data).map_err(|e| e.to_string()); }
        #[cfg(not(target_os = "android"))]
        { Err("unsupported".into()) }
    }

    /// Czy jest biometria klasy STRONG (odcisk palca).
    pub fn bio_available(&self) -> bool {
        #[cfg(target_os = "android")]
        {
            #[derive(Deserialize)]
            struct A { available: bool }
            return self.handle.run_mobile_plugin::<A>("bioAvailable", ()).map(|a| a.available).unwrap_or(false);
        }
        #[cfg(not(target_os = "android"))]
        { false }
    }

    /// Szyfruje dane kluczem Keystore wymagającym odcisku (pokazuje okno biometrii).
    #[allow(unused_variables)]
    pub fn bio_enroll(&self, b64: String, title: String) -> Result<String, String> {
        #[cfg(target_os = "android")]
        {
            #[derive(Serialize)]
            struct E { data: String, title: String }
            return self.handle.run_mobile_plugin::<DataResp>("bioEnroll", E { data: b64, title }).map(|r| r.data).map_err(|e| e.to_string());
        }
        #[cfg(not(target_os = "android"))]
        { Err("unsupported".into()) }
    }

    /// Odszyfrowuje dane po potwierdzeniu odciskiem.
    #[allow(unused_variables)]
    pub fn bio_unlock(&self, blob: String, title: String) -> Result<String, String> {
        #[cfg(target_os = "android")]
        {
            #[derive(Serialize)]
            struct E { data: String, title: String }
            return self.handle.run_mobile_plugin::<DataResp>("bioUnlock", E { data: blob, title }).map(|r| r.data).map_err(|e| e.to_string());
        }
        #[cfg(not(target_os = "android"))]
        { Err("unsupported".into()) }
    }

    pub fn bio_delete(&self) {
        #[cfg(target_os = "android")]
        { let _ = self.handle.run_mobile_plugin::<serde_json::Value>("bioDelete", ()); }
    }

    pub fn info(&self) -> Option<DeviceInfo> {
        #[cfg(target_os = "android")]
        { return self.handle.run_mobile_plugin::<DeviceInfo>("info", ()).ok(); }
        #[cfg(not(target_os = "android"))]
        { None }
    }
}

pub trait BastionExt<R: Runtime> { fn bastion(&self) -> &Bastion<R>; }
impl<R: Runtime, T: Manager<R>> BastionExt<R> for T {
    fn bastion(&self) -> &Bastion<R> { self.state::<Bastion<R>>().inner() }
}

pub fn init<R: Runtime>() -> TauriPlugin<R> {
    Builder::new("bastion")
        .setup(|app, _api| {
            #[cfg(target_os = "android")]
            {
                let handle = _api.register_android_plugin("pl.bastion.hardening", "HardeningPlugin")?;
                app.manage(Bastion { handle });
            }
            #[cfg(not(target_os = "android"))]
            app.manage(Bastion::<R> { _p: std::marker::PhantomData });
            Ok(())
        })
        .build()
}
