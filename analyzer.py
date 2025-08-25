# analyzer.py

def read_rules(file_path):
    """Reads firewall rules from a text file and returns them as a list."""
    try:
        with open(file_path, 'r') as file:
            # Read all lines, strip leading/trailing whitespace, and filter out blank lines
            rules = [line.strip() for line in file if line.strip()]
        return rules
    except FileNotFoundError:
        print(f"Error: The file '{file_path}' was not found.")
        return []

def parse_rule(rule_line):
    """
    Parses a single Cisco ACL-like rule line into a structured dictionary.
    Example: "access-list 101 permit tcp any any eq 80 log"
    """
    parts = rule_line.split()
    if len(parts) < 6:
        return None # Not a valid rule format

    rule = {
        "access_list_id": parts[1],
        "action": parts[2],
        "protocol": parts[3],
        "source_ip": "any",
        "destination_ip": "any",
        "source_port": None,
        "destination_port": None,
        "log": False
    }
    
    # Parse source and destination IPs
    src_ip_index = 4
    dest_ip_index = 5

    # Check for 'host' keyword for source IP
    if parts[src_ip_index] == "host":
        rule["source_ip"] = parts[src_ip_index + 1]
        src_ip_index += 1
        dest_ip_index += 1
    else:
        rule["source_ip"] = parts[src_ip_index]

    # Check for 'host' keyword for destination IP
    if parts[dest_ip_index] == "host":
        rule["destination_ip"] = parts[dest_ip_index + 1]
    else:
        rule["destination_ip"] = parts[dest_ip_index]


    # Check for port numbers and logging
    if "eq" in parts:
        try:
            port_index = parts.index("eq")
            rule["destination_port"] = parts[port_index + 1]
        except (ValueError, IndexError):
            pass

    if "log" in parts:
        rule["log"] = True

    return rule

def check_overly_permissive_rules(parsed_rules):
    """
    Checks for overly permissive rules, such as "permit any any".
    Returns a list of findings.
    """
    findings = []
    for i, rule in enumerate(parsed_rules):
        # We check for rules that permit any protocol from any source to any destination.
        if rule and rule["action"] == "permit" and rule["source_ip"] == "any" and rule["destination_ip"] == "any":
            
            # This is too broad unless a port is specified.
            # We'll consider it a major finding if it's "permit ip any any"
            if rule["protocol"] == "ip":
                findings.append(f"Major Finding: Rule #{i+1} is overly permissive (permit all IP traffic).")
            # Or if no port is specified
            elif rule["destination_port"] is None:
                findings.append(f"Minor Finding: Rule #{i+1} is overly permissive (permit any {rule['protocol']} traffic).")
            
    return findings

def check_missing_logging(parsed_rules):
    """
    Checks for deny rules that do not have logging enabled.
    Returns a list of findings.
    """
    findings = []
    for i, rule in enumerate(parsed_rules):
        # We check for deny rules that do not have the 'log' keyword.
        if rule and rule["action"] == "deny" and not rule["log"]:
            findings.append(f"Minor Finding: Rule #{i+1} is a deny rule without logging enabled.")
            
    return findings

def check_vulnerable_ports(parsed_rules):
    """
    Checks for permit rules that allow access to commonly vulnerable ports.
    Returns a list of findings.
    """
    findings = []
    # A list of ports for unencrypted or vulnerable services
    vulnerable_ports = ["23", "80", "445", "139"]  

    for i, rule in enumerate(parsed_rules):
        # We only care about permit rules with a destination port.
        if rule and rule["action"] == "permit" and rule["destination_port"] is not None:
            # If the port is in our list of vulnerable ports
            if rule["destination_port"] in vulnerable_ports:
                findings.append(f"Major Finding: Rule #{i+1} allows access to a vulnerable port ({rule['destination_port']}).")
    
    return findings

def check_shadowed_rules(parsed_rules):
    """
    Checks for rules that are "shadowed" by a previous, more general rule.
    Returns a list of findings.
    """
    findings = []
    
    # Iterate through each rule and compare it to all rules that came before it.
    for i in range(len(parsed_rules)):
        current_rule = parsed_rules[i]
        
        # Skip rules that are not valid
        if not current_rule:
            continue
            
        # Compare the current rule to all rules before it
        for j in range(i):
            previous_rule = parsed_rules[j]

            # Check if the previous rule is a general "permit any any" rule
            if previous_rule and \
               previous_rule["action"] == "permit" and \
               previous_rule["protocol"] == "ip" and \
               previous_rule["source_ip"] == "any" and \
               previous_rule["destination_ip"] == "any":
                
                # If a "permit any any" rule is found before the current rule, it's shadowed.
                findings.append(f"Major Finding: Rule #{i+1} is shadowed by a previous overly permissive rule (Rule #{j+1}).")
                break # Move to the next current_rule after finding one shadow
                
    return findings

if __name__ == "__main__":
    file_path = "rules.txt"
    raw_rules = read_rules(file_path)

    if raw_rules:
        parsed_rules = [parse_rule(rule) for rule in raw_rules]
        
        # Run the analysis functions
        permissive_findings = check_overly_permissive_rules(parsed_rules)
        logging_findings = check_missing_logging(parsed_rules)
        vulnerable_port_findings = check_vulnerable_ports(parsed_rules)
        shadowed_findings = check_shadowed_rules(parsed_rules)

        # Print the report
        print("\n--- Vulnerability Analysis Report ---")
        
        if permissive_findings:
            print("\nOverly Permissive Rules:")
            for finding in permissive_findings:
                print(f"- {finding}")
        else:
            print("\nNo overly permissive rules found.")

        if logging_findings:
            print("\nMissing Logging on Deny Rules:")
            for finding in logging_findings:
                print(f"- {finding}")
        else:
            print("\nNo deny rules with missing logging found.")

        if vulnerable_port_findings:
            print("\nVulnerable Ports Found:")
            for finding in vulnerable_port_findings:
                print(f"- {finding}")
        else:
            print("\nNo vulnerable ports found.")

        if shadowed_findings:
            print("\nShadowed Rules Found:")
            for finding in shadowed_findings:
                print(f"- {finding}")
        else:
            print("\nNo shadowed rules found.")

        print("\n--- End of Report ---")