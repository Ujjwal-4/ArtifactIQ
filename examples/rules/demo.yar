rule ArtifactIQ_training_marker : training {
    meta:
        description = "Synthetic marker in execution_checks.json"
    strings:
        $marker = "Synthetic Office application started PowerShell" ascii
    condition:
        $marker
}
