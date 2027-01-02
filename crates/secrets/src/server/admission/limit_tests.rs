use super::accept::limits_for;

/// Test-analyzer H7: the packaged limit and each cap boundary are literals here,
/// not values read back from the service file or the production constants.
#[test]
fn descriptor_limits_size_the_two_registration_tables_independently() {
    let unit = include_str!("../../../../../systemd/secretsd.service");
    assert!(unit.lines().any(|line| line == "LimitNOFILE=2048"));
    assert_eq!(limits_for(2048).unwrap(), (512, 256));
    assert_eq!(limits_for(1414).unwrap(), (512, 256));
    assert_eq!(limits_for(1413).unwrap(), (511, 255));
    assert_eq!(limits_for(420).unwrap(), (15, 7));
    assert_eq!(limits_for(392).unwrap(), (1, 0));
    assert_eq!(limits_for(390).unwrap(), (0, 0));
    assert_eq!(limits_for(0).unwrap(), (0, 0));
}
