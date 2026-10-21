import config

_ROW = '<tr><td class="e">{k}</td><td class="v">{local}</td><td class="v">{master}</td></tr>'
_ROW1 = '<tr><td class="e">{k}</td><td class="v" colspan="2">{v}</td></tr>'


def _row(k: str, local, master=None) -> str:
    if master is None:
        return _ROW1.format(k=k, v=local)
    return _ROW.format(k=k, local=local, master=master)


def render() -> bytes:
    extra_rows = ""
    if config.PHP_VERSION.startswith("8.5"):
        extra_rows += _row("fatal_error_backtraces", "On", "On")

    html = f"""<!DOCTYPE html>
<html><head><title>phpinfo()</title>
<style>body{{background-color:#fff;color:#000;font-family:sans-serif}}
table{{border-collapse:collapse;width:600px;margin:0 auto}}
.e{{background-color:#ccccff;font-weight:bold;width:40%}}
.v{{background-color:#cccccc}}
h1{{text-align:center}}h2{{background-color:#9999cc;padding:4px}}</style>
</head><body>
<table><tr><td><h1>PHP Version {config.PHP_VERSION}</h1></td></tr></table>
<h2>System</h2>
<table>
{_row("System", "Linux {} 6.1.0-28-amd64 #1 SMP x86_64".format(config.CERT_CN or "www"))}
{_row("Build Date", "Jun  3 2026 14:02:11")}
{_row("Server API", config.SERVER_API)}
{_row("Virtual Directory Support", "disabled")}
{_row("Configuration File (php.ini) Path", "/etc/php/8.3/apache2")}
{_row("Loaded Configuration File", "/etc/php/8.3/apache2/php.ini")}
</table>
<h2>Core</h2>
<table>
<tr><td class="e">Directive</td><td class="e">Local Value</td><td class="e">Master Value</td></tr>
{_row("display_errors", "On" if config.DISPLAY_ERRORS_PERSONA else "Off", "On" if config.DISPLAY_ERRORS_PERSONA else "Off")}
{_row("memory_limit", f"{config.MEMORY_LIMIT_BYTES // (1024*1024)}M", f"{config.MEMORY_LIMIT_BYTES // (1024*1024)}M")}
{_row("post_max_size", f"{config.POST_MAX_SIZE_BYTES // (1024*1024)}M", f"{config.POST_MAX_SIZE_BYTES // (1024*1024)}M")}
{_row("upload_max_filesize", "2M", "2M")}
{_row("max_file_uploads", str(config.MAX_FILE_UPLOADS), str(config.MAX_FILE_UPLOADS))}
{_row("max_input_nesting_level", str(config.MAX_INPUT_NESTING_LEVEL), str(config.MAX_INPUT_NESTING_LEVEL))}
{_row("max_input_vars", "1000", "1000")}
{_row("max_execution_time", "30", "30")}
{extra_rows}
</table>
<h2>session</h2>
<table>
<tr><td class="e">Directive</td><td class="e">Local Value</td><td class="e">Master Value</td></tr>
{_row("session.upload_progress.enabled", "On" if config.SESSION_UPLOAD_PROGRESS_ENABLED else "Off", "On" if config.SESSION_UPLOAD_PROGRESS_ENABLED else "Off")}
{_row("session.upload_progress.cleanup", "On", "On")}
{_row("session.upload_progress.prefix", "upload_progress_", "upload_progress_")}
{_row("session.upload_progress.name", "PHP_SESSION_UPLOAD_PROGRESS", "PHP_SESSION_UPLOAD_PROGRESS")}
{_row("session.save_handler", "files", "files")}
{_row("session.gc_maxlifetime", "1440", "1440")}
</table>
</body></html>
"""
    return html.encode("utf-8")
