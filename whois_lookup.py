#!/usr/bin/env python3
import argparse
import whois
import time
import concurrent.futures
import idna

def normalize_domain(domain: str) -> str:
    """Normalize domain by stripping www. and converting IDN to punycode."""
    domain = domain.strip().lower()
    if not domain or domain.startswith("#"):
        return None
    if domain.startswith("www."):
        domain = domain[4:]
    try:
        return idna.encode(domain).decode("ascii")
    except idna.IDNAError:
        return None

def lookup_domain(domain: str) -> str:
    """Perform WHOIS lookup for a single domain."""
    try:
        info = whois.whois(domain)
        registrar = info.registrar or "Unknown Registrar"
        return f"{domain}: {registrar}"
    except Exception as e:
        return f"{domain}: Error -> {e}"

def main():
    parser = argparse.ArgumentParser(description="WHOIS Lookup Tool")
    parser.add_argument("domains", nargs="*", help="Domain names to lookup")
    parser.add_argument("--file", "-f", help="Path to file with domains list")
    parser.add_argument("--workers", "-w", type=int, default=5, help="Max concurrent lookups (default=5)")
    parser.add_argument("--delay", "-d", type=float, default=0.5, help="Delay between lookups in seconds")
    args = parser.parse_args()

    # Collect domains from CLI and/or file
    domains = args.domains
    if args.file:
        try:
            with open(args.file, "r") as f:
                file_domains = [line.strip() for line in f if line.strip()]
                domains.extend(file_domains)
        except FileNotFoundError:
            print(f"Error: file {args.file} not found")
            return

    # Normalize and deduplicate
    domains = [normalize_domain(d) for d in domains]
    domains = [d for d in domains if d]  # remove invalid
    domains = list(set(domains))  # deduplicate

    if not domains:
        print("No valid domains to process.")
        return

    print(f"Processing {len(domains)} domains...")

    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as executor:
        future_to_domain = {executor.submit(lookup_domain, d): d for d in domains}
        for future in concurrent.futures.as_completed(future_to_domain):
            domain = future_to_domain[future]
            time.sleep(args.delay)  # pacing before next request
            try:
                result = future.result(timeout=15)
            except Exception as e:
                result = f"{domain}: Error -> {e}"
            results.append(result)
            print(result)

    # Save results
    with open("whois_results.txt", "w") as f:
        f.write("\n".join(results))

    print("\n✅ Results saved to whois_results.txt")

if __name__ == "__main__":
    main()