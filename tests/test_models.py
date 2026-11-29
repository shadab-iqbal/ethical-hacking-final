from enumtool.models import (CommandRecord, HostResult, OSType, Service,
                             WindowsInfo)


def test_markdown_output():
    h = HostResult(ip="192.168.1.10", hostname="srv01", os_type=OSType.WINDOWS)
    h.add_service(Service(445, "tcp", "microsoft-ds"))
    h.add_service(Service(80, "tcp", "http", "IIS 10.0"))
    h.add_service(Service(80, "tcp", "http", "IIS 10.0"))   # duplicate ignored
    h.windows = WindowsInfo(netbios_name="SRV01", domain="CORP")
    h.add_note("OS is probably Windows Server 2016 or later")
    h.add_command(CommandRecord("nmap -sV 192.168.1.10", "PORT STATE\n80/tcp open"))

    assert len(h.services) == 2
    assert h.verified_markdown().index("| 80 |") < h.verified_markdown().index("| 445 |")
    print(h.verified_markdown())
    print(h.unverified_markdown())
    print(h.commands_markdown())


if __name__ == "__main__":
    test_markdown_output()
