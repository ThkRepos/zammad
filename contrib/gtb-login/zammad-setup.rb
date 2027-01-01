# Copyright (C) 2012-2026 Zammad Foundation, https://zammad-foundation.org/

# Runs inside zammad-railsserver with `bundle exec rails runner /gtb/zammad-setup.rb <step>`, see README.md.
#
#   install         creates the emergency account and closes the open set-up page
#   gtb             offers GTB as the only way to sign in
#   password        brings the password form back, if GTB is not available
#   admin <code>    makes a person who has signed in with GTB an administrator and agent

UserInfo.current_user_id = 1

def create_account
  raise 'There is an administrator already.' if User.admin_user_exists?(except_user_id: [1])

  User.create!(
    login: ENV.fetch('ADMIN_EMAIL'), email: ENV.fetch('ADMIN_EMAIL'), password: ENV.fetch('ADMIN_PASSWORD'),
    firstname: 'Notkonto', lastname: 'Zammad', active: true,
    roles: Role.where(name: %w[Admin Agent]), groups: Group.all
  )
  Setting.set('system_init_done', true)
  Setting.set('locale_default', 'de-de')
  Setting.set('timezone_default', 'Europe/Berlin')
  Setting.set('user_create_account', false)
end

def use_gtb
  Setting.set('auth_openid_connect_credentials', {
                'display_name' => 'GTB',
                'identifier'   => ENV.fetch('OIDC_CLIENT_ID'),
                'issuer'       => ENV.fetch('OIDC_ISSUER'),
                'scope'        => 'openid profile',
                'pkce'         => true,
              })
  Setting.set('auth_openid_connect', true)
  Setting.set('user_show_password_login', false)
  Setting.set('user_lost_password', false)
end

def make_admin(code)
  start = code.to_s.downcase.gsub(%r{\s}, '')
  raise 'The code has eight characters, as shown on the sign-in page.' if !start.match?(%r{\A[0-9a-f]{8}\z})

  found = Authorization.where(provider: 'openid_connect').where('uid LIKE ?', "#{start}%").to_a
  raise 'Nobody with this code has signed in to Zammad yet.' if found.size != 1

  user = found.first.user
  user.update!(roles: user.roles | Role.where(name: %w[Admin Agent]), groups: Group.all)
  puts "Administrator: #{user.fullname}"
end

case ARGV.first
when 'install'  then create_account
when 'gtb'      then use_gtb
when 'password' then Setting.set('user_show_password_login', true)
when 'admin'    then make_admin(ARGV.drop(1).join(' '))
else abort 'Usage: zammad-setup.rb install | gtb | password | admin <code>'
end
puts 'Done.'
