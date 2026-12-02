const MANIFEST_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity
    version="0.2.0.0"
    processorArchitecture="*"
    name="PacketWeir.Setup"
    type="win32"
  />
  <description>PacketWeir Setup Wizard &amp; Uninstaller</description>
  <dependency>
    <dependentAssembly>
      <assemblyIdentity
        type="win32"
        name="Microsoft.Windows.Common-Controls"
        version="6.0.0.0"
        processorArchitecture="*"
        publicKeyToken="6595b64144ccf1df"
        language="*"
      />
    </dependentAssembly>
  </dependency>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
    </windowsSettings>
  </application>
</assembly>
"#;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=../packetweir-ui/icons/icon.ico");
    #[cfg(windows)]
    {
        let mut res = tauri_winres::WindowsResource::new();
        res.set_icon("../packetweir-ui/icons/icon.ico");
        res.set("ProductName", "PacketWeir");
        res.set("FileDescription", "PacketWeir Setup Wizard & Uninstaller");
        res.set("CompanyName", "PacketWeir Contributors");
        res.set("FileVersion", "0.2.0.0");
        res.set("ProductVersion", "0.2.0");
        res.set_manifest(MANIFEST_XML);
        res.compile().expect("Failed to compile Windows resources for packetweir-setup");
    }
}
