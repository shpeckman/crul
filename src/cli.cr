require "./crul/cli"

# Packages install the program as bin/crul next to share/crul.
Process.executable_path.try do |program|
  Crul::Session.packaged_ca_bundle = File.expand_path("../../share/crul/cacert.pem", program)
end

exit Crul::CLI.run(ARGV)
