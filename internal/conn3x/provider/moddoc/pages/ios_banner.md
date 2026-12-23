**Experimental.** Network devices are new, and this module may change between releases. It's tested against a parsed running configuration only, not yet on a lab device, so try it on one first.

Use `ios_banner` to put a banner on a Cisco IOS XE device, such as the legal warning most hardening checklists want before the login prompt. The text can run over as many lines as it needs. The change goes in like every IOS step does: under a revert timer, then a confirm over a new login and `write memory`, once per device per circuit. See [`ios_config`](/modules/ios_config), including the configuration archive it needs.

## Example usage

```hcl
step "warning" {
  ios_banner {
    type = "login"
    text = <<-EOT
      Authorised access only.
      Activity on this device is logged.
    EOT
  }
}
```
<!-- reference -->
## How it works

**Types.** `login` shows before the login prompt, `motd` is the message of the day, and `exec` shows once someone is in.

**Typing it in.** A banner can't go in as separate lines, because each line would be taken as a command. So Conn3x types it as one: `banner login`, a delimiter, the text, and the delimiter again on a line of its own. The delimiter is the first of `@ # % ~ | ^` that your text doesn't hold.

**In sync.** IOS prints every banner's delimiter as `^C`, whatever was typed, either as `banner motd ^CText^C` on one line or with the text on the lines between. Conn3x reads the text between the two, and compares it with yours. A line break at the start or end of the text isn't compared, so a heredoc's trailing one doesn't matter. A banner changed by hand shows as out of sync, and the next apply puts yours back.

**What a banner can't hold.** Printable text and line breaks only. A line can't start with `%` or `ERROR:`, since IOS's own refusals do, and Conn3x reads them from the output of the session that types the banner. A banner already on the device with such a line, set by hand or by another tool, is fine: when Conn3x reads `show running-config` it skips the text between `banner <type> ^C` and the closing `^C`.

## Removal

By default, deleting an `ios_banner` step stops tracking it and leaves the banner on the device. With `on_remove = "delete"`, Conn3x sends `no banner <type>`.

## From Ansible

`conn3x convert ansible` turns `cisco.ios.ios_banner` tasks into `ios_banner` steps: `banner` becomes `type`, and `text` carries over. `multiline_delimiter` is dropped, since Conn3x picks its own and the banner comes out the same. `state: present`, the default, converts. `state: absent` stays a TODO, since removing a banner is deleting its step with `on_remove = "delete"`. So do the `incoming` and `slip-ppp` banners, and a text the step would refuse, with the step's own message.
