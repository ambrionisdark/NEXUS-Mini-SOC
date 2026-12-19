from monitoring.monitor import SOCMonitor


def main():

    print("\n===================================")
    print("       NEXUS MINI-SOC PLATFORM")
    print("===================================")

    print("[INFO] Initializing continuous monitoring...")

    try:

        monitor = SOCMonitor(interval=30)

        print("\n[SUCCESS] NEXUS is now running.")
        print("[INFO] Continuous Windows Security monitoring enabled.")
        print("[INFO] Detection rules: 3")
        print("[INFO] Monitoring interval: 30 seconds")
        print("[INFO] Press CTRL + C to stop NEXUS.")

        monitor.start()

    except KeyboardInterrupt:

        print("\n[INFO] NEXUS shutdown requested.")

    except Exception as error:

        print("\n[ERROR] NEXUS could not start:", error)


if __name__ == "__main__":
    main()