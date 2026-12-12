#!/bin/sh
# Usage: repo.sh PACKAGES SITE
#
# Builds signed apt and dnf repositories from the .deb and .rpm files in the
# directory PACKAGES into the directory SITE. Signs the indexes with the secret
# key in the gpg keyring. Fails if an RPM is unsigned, or if any signature does
# not match denyd.asc, the public key users install.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
packages=$1
site=$2

mkdir -p "$site/deb/pool" "$site/rpm"
cp "$packages"/*.deb "$site/deb/pool/"
cp "$packages"/*.rpm "$site/rpm/"
cp "$here/denyd.asc" "$here/denyd.repo" "$site/"
cd "$site"
gpg --dearmor <denyd.asc >denyd.gpg

(
	cd deb
	for arch in amd64 arm64; do
		dir=dists/stable/main/binary-$arch
		mkdir -p "$dir"
		apt-ftparchive --arch "$arch" packages pool >"$dir/Packages"
		gzip -9nk "$dir/Packages"
	done
	# Written outside dists/stable, or Release would list itself.
	apt-ftparchive \
		-o APT::FTPArchive::Release::Origin=denyd \
		-o APT::FTPArchive::Release::Label=denyd \
		-o APT::FTPArchive::Release::Suite=stable \
		-o APT::FTPArchive::Release::Codename=stable \
		-o APT::FTPArchive::Release::Components=main \
		-o APT::FTPArchive::Release::Architectures='amd64 arm64' \
		release dists/stable >Release
	mv Release dists/stable/
	cd dists/stable
	gpg --batch --clearsign --output InRelease Release
	gpg --batch --armor --detach-sign --output Release.gpg Release
)

createrepo_c --quiet rpm
gpg --batch --armor --detach-sign rpm/repodata/repomd.xml

gpgv --keyring ./denyd.gpg deb/dists/stable/InRelease
gpgv --keyring ./denyd.gpg deb/dists/stable/Release.gpg deb/dists/stable/Release
gpgv --keyring ./denyd.gpg rpm/repodata/repomd.xml.asc rpm/repodata/repomd.xml
# At the default level, --checksig accepts an RPM that has no signature.
rpmdb=$(mktemp -d)
rpmkeys --dbpath "$rpmdb" --import denyd.asc
rpmkeys --dbpath "$rpmdb" --define '_pkgverify_level signature' --checksig rpm/*.rpm
rm -r "$rpmdb"
