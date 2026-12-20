package sbom

import (
	"reflect"
	"testing"
)

// Every Component field must survive NormalizeComponent.
func TestNormalizeComponentKeepsEveryField(t *testing.T) {
	var c Component
	v := reflect.ValueOf(&c).Elem()
	for i := 0; i < v.NumField(); i++ {
		f := v.Field(i)
		switch f.Kind() {
		case reflect.String:
			f.SetString("x")
		case reflect.Bool:
			f.SetBool(true)
		case reflect.Slice:
			s := reflect.MakeSlice(f.Type(), 1, 1)
			if s.Index(0).Kind() == reflect.String {
				s.Index(0).SetString("x")
			} else if s.Index(0).Kind() == reflect.Uint8 {
				s = reflect.ValueOf([]byte(`{}`)).Convert(f.Type())
			}
			f.Set(s)
		case reflect.Map:
			m := reflect.MakeMap(f.Type())
			m.SetMapIndex(reflect.ValueOf("k"), reflect.ValueOf("v"))
			f.Set(m)
		default:
			t.Fatalf("field %s: unhandled kind %s", v.Type().Field(i).Name, f.Kind())
		}
	}
	out := reflect.ValueOf(NormalizeComponent(c))
	for i := 0; i < out.NumField(); i++ {
		if out.Field(i).IsZero() {
			t.Errorf("NormalizeComponent dropped field %s", out.Type().Field(i).Name)
		}
	}
}
