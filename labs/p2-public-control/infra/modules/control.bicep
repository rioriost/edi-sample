targetScope = 'resourceGroup'

param location string
param environmentName string
param tags object
param config {
  expires: string
  source: string
  target: string
  writer: string
  writer_ip: string
  authority_zone: string
  authority_name: string
  authority_ip: string
}

var profiles = [
  { role: 'source', prefix: '10.240.36.0/28', ip: '10.240.36.4' }
  { role: 'target', prefix: '10.240.36.16/28', ip: '10.240.36.20' }
]
// Azure's Linux provisioning API requires a public key. The private half was discarded in memory.
var discardedKey = 'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDDrTvVgn1W8XsRSaQzLLzzOfW4otm4wa0/1uaiQL81ANh8o4A9Pk+nDkeDAUlltz+DnR7EAq5SATuG0EORIyt0aHGnWdykeBB2RMO8Lw6FBupPiEnaMC9rP0f7WJIquhjPu66OlcDDh0mpT631USCdRdNaAK3okRBPA4JEeZWA4iQL36UL4iHGaGBlqyAixxdfyeZA88FsqQGH2zAS0sZKJ++gUXhQe1pYtSovaaeed2lgtqDSFExOwm4L4N89/m23sxVev3KskiADj7Nye59nq/iY51M9U+OQYS/kuzv8UNTSLAi9L36g64uEu7qvR9iRW8CBM7SporZLvKXXlHuh4y/C1KsXt0JJcS7UlkYXRTJIbOi5N0sBF4BatE2CvqIGXeWcX/I+ue5AoqGkLXMX5lJjjIUgn/sQRjur5l29+Q93hQzZajUSPqLOIyK9U+XWygxLQkBcE2cs3o3c2Wa9Z0xE2Nd7WPKs/XYY+7I3Ejf8JGX6TBUoHMPa9mUaY9E='
var guest = loadTextContent('../../scripts/probe.py')

func rule(name string, priority int, direction string, access string, protocol string, source string, destination string, port string) object => {
  name: name
  properties: {
    priority: priority
    direction: direction
    access: access
    protocol: protocol
    sourceAddressPrefix: source
    sourcePortRange: '*'
    destinationAddressPrefix: destination
    destinationPortRange: port
  }
}

resource networks 'Microsoft.Network/virtualNetworks@2025-05-01' = [for (p, i) in profiles: {
  name: 'vnet-${environmentName}-${p.role}'
  location: location
  tags: tags
  properties: {
    addressSpace: { addressPrefixes: [p.prefix] }
    subnets: [
      {
        name: 'control'
        properties: {
          addressPrefix: p.prefix
          defaultOutboundAccess: false
          networkSecurityGroup: { id: nsgs[i].id }
        }
      }
    ]
  }
}]

resource nsgs 'Microsoft.Network/networkSecurityGroups@2025-05-01' = [for p in profiles: {
  name: 'nsg-${environmentName}-${p.role}'
  location: location
  tags: tags
  properties: {
    securityRules: concat(
      p.role == 'target' ? [
        rule('AllowSourcePublicIpv4', 100, 'Inbound', 'Allow', 'Tcp', '${config.source}/32', '${p.ip}/32', '5432')
      ] : [],
      [
        rule('DenyOtherInbound', 110, 'Inbound', 'Deny', '*', '*', '*', '*')
        rule('AllowRunCommandAgentHttps', 100, 'Outbound', 'Allow', 'Tcp', '${p.ip}/32', 'AzureCloud', '443')
      ],
      p.role == 'source' ? [
        rule('AllowControlPublicIpv4', 110, 'Outbound', 'Allow', 'Tcp', '${p.ip}/32', '${config.target}/32', '5432')
      ] : [],
      p.role == 'source' && !empty(config.writer_ip) ? [
        rule('AllowExactWriterPublicIpv4', 120, 'Outbound', 'Allow', 'Tcp', '${p.ip}/32', '${config.writer_ip}/32', '5432')
      ] : [],
      p.role == 'source' && !empty(config.authority_ip) ? [
        rule('AllowExactDnsAuthorityUdp', 130, 'Outbound', 'Allow', 'Udp', '${p.ip}/32', '${config.authority_ip}/32', '53')
      ] : [],
      [
        rule('DenyOtherOutbound', 4096, 'Outbound', 'Deny', '*', '*', '*', '*')
      ]
    )
  }
}]

resource nics 'Microsoft.Network/networkInterfaces@2025-05-01' = [for (p, i) in profiles: {
  name: 'nic-${environmentName}-${p.role}'
  location: location
  tags: tags
  properties: {
    enableIPForwarding: false
    enableAcceleratedNetworking: false
    ipConfigurations: [
      {
        name: 'primary'
        properties: {
          primary: true
          privateIPAllocationMethod: 'Static'
          privateIPAddressVersion: 'IPv4'
          privateIPAddress: p.ip
          subnet: { id: '${networks[i].id}/subnets/control' }
          publicIPAddress: { id: resourceId('Microsoft.Network/publicIPAddresses', 'pip-${environmentName}-${p.role}') }
        }
      }
    ]
  }
}]

resource vms 'Microsoft.Compute/virtualMachines@2025-11-01' = [for (p, i) in profiles: {
  name: 'vm-${environmentName}-${p.role}'
  location: location
  tags: tags
  properties: {
    hardwareProfile: { vmSize: 'Standard_D2as_v5' }
    securityProfile: {
      securityType: 'TrustedLaunch'
      uefiSettings: {
        secureBootEnabled: true
        vTpmEnabled: true
      }
    }
    storageProfile: {
      imageReference: {
        publisher: 'Canonical'
        offer: 'ubuntu-24_04-lts'
        sku: 'server'
        version: '24.04.202611170'
      }
      osDisk: {
        name: 'disk-${environmentName}-${p.role}'
        osType: 'Linux'
        createOption: 'FromImage'
        diskSizeGB: 32
        deleteOption: 'Delete'
        managedDisk: { storageAccountType: 'StandardSSD_LRS' }
      }
    }
    osProfile: {
      computerName: 'p2-public-${p.role}'
      #disable-next-line adminusername-should-not-be-literal
      adminUsername: 'labrunner'
      allowExtensionOperations: true
      customData: base64(replace(replace('''
#cloud-config
ssh_pwauth: false
write_files:
  - path: /opt/edi-p2-public-control/probe.py
    permissions: '0500'
    encoding: b64
    content: GUEST_BASE64
  - path: /opt/edi-p2-public-control/config.json
    permissions: '0400'
    encoding: b64
    content: CONFIG_BASE64
runcmd:
  - [systemctl, mask, --now, ssh.socket, ssh.service]
  - [rm, -f, /home/labrunner/.ssh/authorized_keys]
''', 'GUEST_BASE64', base64(guest)), 'CONFIG_BASE64', base64(string(union(config, { role: p.role, local_ip: p.ip })))))
      linuxConfiguration: {
        disablePasswordAuthentication: true
        provisionVMAgent: true
        patchSettings: { patchMode: 'ImageDefault' }
        ssh: {
          publicKeys: [
            {
              path: '/home/labrunner/.ssh/authorized_keys'
              keyData: discardedKey
            }
          ]
        }
      }
    }
    networkProfile: {
      networkInterfaces: [{ id: nics[i].id, properties: { primary: true, deleteOption: 'Delete' } }]
    }
    diagnosticsProfile: { bootDiagnostics: { enabled: false } }
  }
}]
