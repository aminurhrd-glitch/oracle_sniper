        # A stopped or otherwise non-running instance must not trigger a duplicate launch.
        log("Existing instance is not RUNNING. No duplicate launch will be attempted.")
        send_email(
            "OCI instance needs attention",
            f"An instance named {DISPLAY_NAME} already exists in state {state}.\n"
            "The retry workflow will stop to avoid creating a duplicate. "
            "Please inspect the instance in the OCI Console.",
        )
        set_github_output("done", "true")
        return

    ad = pick_availability_domain(identity)
    subnet_id = pick_subnet(network)
    image_id = pick_image(compute)
    sizes = ", ".join(f"{o:g} OCPU/{m:g} GB" for o, m in SHAPE_CONFIGS) if IS_FLEX else "fixed size"
    log(f"Region {OCI_CONFIG['region']} | {SHAPE} | trying: {sizes}")
    log("Retry policy: try both sizes in order; wait exactly 300 seconds after a failed cycle.")

    deadline = time.time() + RUN_MINUTES * 60
    attempt = 0
    while True:
        attempt += 1
        wait = RETRY_INTERVAL
        limit_hits = 0

        for ocpus, mem in SHAPE_CONFIGS:
            size = f"{ocpus:g} OCPU/{mem:g} GB" if IS_FLEX else "fixed size"
            details = oci.core.models.LaunchInstanceDetails(
                compartment_id=COMPARTMENT,
                availability_domain=ad,
                display_name=DISPLAY_NAME,
                shape=SHAPE,
                shape_config=oci.core.models.LaunchInstanceShapeConfigDetails(
                    ocpus=ocpus, memory_in_gbs=mem
                ) if IS_FLEX else None,
                source_details=oci.core.models.InstanceSourceViaImageDetails(
                    image_id=image_id,
                    boot_volume_size_in_gbs=BOOT_VOLUME_GB,
                    boot_volume_vpus_per_gb=10,  # Balanced performance, as selected in OCI Console
                ),
                create_vnic_details=oci.core.models.CreateVnicDetails(
                    subnet_id=subnet_id, assign_public_ip=True
                ),
                is_pv_encryption_in_transit_enabled=True,
                metadata={"ssh_authorized_keys": SSH_PUBLIC_KEY},
            )
            try:
                inst = compute.launch_instance(details, retry_strategy=NO_RETRY).data
            except oci.exceptions.ServiceError as err:
                if is_capacity_error(err):
                    log(f"#{attempt} {size}: out of capacity")
                    time.sleep(3)
                    continue
                if err.status == 429:
                    log(
                        f"#{attempt} rate limited (429) - stopping this cycle "
                        "and waiting the fixed five-minute interval"
                    )
                    wait = RETRY_INTERVAL
                    break
                if err.code == "LimitExceeded" or "limit" in (err.message or "").lower():
                    # Quota partly used elsewhere? A smaller size may still fit.
                    log(f"#{attempt} {size}: service limit exceeded")
                    limit_hits += 1
                    if limit_hits == len(SHAPE_CONFIGS):
                        send_email(
                            "OCI sniper stopped: limit exceeded",
                            f"Every size was refused with a limit error:\n{err.message}\n\n"
                            "You probably already use your free A1 quota on another instance.",
                        )
                        set_github_output("done", "true")
                        return
                    continue
                raise

            mask(inst.id)
            log(f"Launch accepted with {size}! Waiting for RUNNING...")
            state = wait_until_running(compute, inst.id)
            if state == "RUNNING":
                notify_running_instance(compute, network, inst, size)
                return

            if state in ("TERMINATED", "TERMINATING"):
                log(
                    f"Launched instance reached {state}. "
                    "No second launch will be attempted in this cycle; "
                    "the next scheduled run will re-check."
                )
                return

            log(
                f"Launch was accepted but the instance is still "
                f"{state or 'in an unknown state'} after the wait. "
                "No duplicate launch will be attempted; the next scheduled run will re-check."
            )
            return

        if time.time() + wait > deadline:
            log(f"No capacity this run ({attempt} attempt(s)). Next scheduled run will retry.")
            return
        time.sleep(wait)


def main():
    # Never let a raw traceback reach the log: OCI errors embed OCIDs and URLs.
    try:
        run()
    except oci.exceptions.ServiceError as err:
        hint = ""
        if err.status in (401, 404):
            hint = " (check OCI_USER_OCID / OCI_TENANCY_OCID / OCI_FINGERPRINT / OCI_PRIVATE_KEY and policies)"
        fail(describe_error(err) + hint)
    except oci.exceptions.InvalidConfig as err:
        fields = err.args[0] if err.args and isinstance(err.args[0], dict) else {}
        fail(f"Invalid OCI config, check these secrets: {', '.join(fields) or 'unknown'}")
    except Exception as err:
        fail(f"{type(err).__name__}: {err}")


if __name__ == "__main__":
    main()
