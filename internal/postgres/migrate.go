// SPDX-License-Identifier: Apache-2.0

package postgres

import (
	"context"
	"embed"
	"regexp"
	"strings"
	"testing/fstest"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
)

//go:embed migrations/*.sql
var migrations embed.FS

func (s Schema) Migrate(ctx context.Context, pool *pgxpool.Pool, down bool) error {
	entries, err := migrations.ReadDir("migrations")
	if err != nil {
		return err
	}
	files := fstest.MapFS{}
	for _, entry := range entries {
		name := entry.Name()
		data, err := migrations.ReadFile("migrations/" + name)
		if err != nil {
			return err
		}
		version, _, _ := strings.Cut(name, "_")
		files[name] = &fstest.MapFile{Data: []byte(s.render(version, string(data)))}
	}
	if !down && s != Public {
		if _, err := pool.Exec(ctx, "CREATE SCHEMA IF NOT EXISTS "+pgx.Identifier{string(s)}.Sanitize()); err != nil {
			return err
		}
	}
	db := stdlib.OpenDBFromPool(pool)
	defer func() { _ = db.Close() }()
	p, err := goose.NewProvider(goose.DialectPostgres, db, files, goose.WithTableName(string(s)+".accounts_go_version"), goose.WithAllowOutofOrder(true), goose.WithDisableGlobalRegistry(true))
	if err != nil {
		return err
	}
	if down {
		_, err = p.Down(ctx)
	} else {
		_, err = p.Up(ctx)
	}
	return err
}

// Each released file refers only to its own backup, including catalog probes.
var (
	rollbackDeclaration = regexp.MustCompile(`CREATE SCHEMA (accounts_go(?:_[a-z_]+)?_rollback);`)
	qualifier           = regexp.MustCompile(`\bpublic\.`)
)

func (s Schema) render(version, stmt string) string {
	if s == Public {
		return stmt
	}
	if match := rollbackDeclaration.FindStringSubmatch(stmt); match != nil {
		backup := regexp.MustCompile(`\b` + match[1] + `\b`)
		stmt = backup.ReplaceAllString(stmt, "ag_rb_"+string(s)+"_"+version)
	}
	stmt = qualifier.ReplaceAllString(stmt, string(s)+".")
	return strings.ReplaceAll(stmt, "SET SCHEMA public;", "SET SCHEMA "+string(s)+";")
}
