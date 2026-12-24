use serde_json::{Value, json};
use syspulse_core::contracts::{
    CpuMetrics, DiskMetrics, MemoryMetrics, MetricsIssue, MetricsSnapshot, MetricsSourceId,
    ProcessInfo,
};

fn sample_snapshot() -> MetricsSnapshot {
    MetricsSnapshot {
        timestamp: "2026-01-02T03:04:05.678Z".to_string(),
        cpu: CpuMetrics {
            usage: 12.5,
            cores: vec![10.0, 15.0],
        },
        memory: MemoryMetrics {
            total: 16_000,
            used: 8_000,
            free: 8_000,
            usage: 50.0,
        },
        disks: vec![DiskMetrics {
            fs: "C:".to_string(),
            size: 1000,
            used: 400,
            usage: 40.0,
        }],
        processes: vec![ProcessInfo {
            pid: 42,
            name: "demo.exe".to_string(),
            cpu: 1.5,
            mem: 2.5,
        }],
        partial: None,
        issues: None,
    }
}

#[test]
fn snapshot_completo_serializa_con_las_claves_del_contrato() {
    let value = serde_json::to_value(sample_snapshot()).unwrap();
    assert_eq!(
        value,
        json!({
            "timestamp": "2026-01-02T03:04:05.678Z",
            "cpu": { "usage": 12.5, "cores": [10.0, 15.0] },
            "memory": { "total": 16000, "used": 8000, "free": 8000, "usage": 50.0 },
            "disks": [{ "fs": "C:", "size": 1000, "used": 400, "usage": 40.0 }],
            "processes": [{ "pid": 42, "name": "demo.exe", "cpu": 1.5, "mem": 2.5 }]
        })
    );
    let object = value.as_object().unwrap();
    assert!(!object.contains_key("partial"));
    assert!(!object.contains_key("issues"));
}

#[test]
fn snapshot_parcial_incluye_partial_e_issues() {
    let mut snapshot = sample_snapshot();
    snapshot.partial = Some(true);
    snapshot.issues = Some(vec![MetricsIssue {
        source: MetricsSourceId::Cpu,
        message: "No se pudo leer CPU".to_string(),
    }]);
    let value = serde_json::to_value(&snapshot).unwrap();
    assert_eq!(value["partial"], json!(true));
    assert_eq!(
        value["issues"],
        json!([{ "source": "cpu", "message": "No se pudo leer CPU" }])
    );

    let roundtrip: MetricsSnapshot = serde_json::from_value(value).unwrap();
    assert_eq!(roundtrip, snapshot);
}

#[test]
fn fuentes_se_serializan_en_minusculas() {
    for (source, expected) in [
        (MetricsSourceId::Cpu, "cpu"),
        (MetricsSourceId::Memory, "memory"),
        (MetricsSourceId::Disks, "disks"),
        (MetricsSourceId::Processes, "processes"),
    ] {
        assert_eq!(serde_json::to_value(source).unwrap(), json!(expected));
        assert_eq!(source.as_str(), expected);
    }
}

#[test]
fn snapshot_sin_partial_deserializa_desde_json_minimo() {
    let value: Value = json!({
        "timestamp": "2026-01-02T03:04:05.678Z",
        "cpu": { "usage": 0, "cores": [] },
        "memory": { "total": 0, "used": 0, "free": 0, "usage": 0 },
        "disks": [],
        "processes": []
    });
    let snapshot: MetricsSnapshot = serde_json::from_value(value).unwrap();
    assert_eq!(snapshot.partial, None);
    assert_eq!(snapshot.issues, None);
}
